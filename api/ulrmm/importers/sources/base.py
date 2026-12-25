# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""What every source delivers, and the checks on it.

A source turns the other RMM's API into one dict:

    clients:       [{ref, name, custom_fields: {name: value},
                     sites: [{ref, name, custom_fields}]}]
    custom_fields: [{model: client|site|agent, name, type, options, and the
                     other FIELD_ATTRS}]
    scripts:       [{name, description, shell, category, args, env_vars, body,
                     timeout, platforms, run_as_user, syntax, favorite,
                     hidden, too_long}]
    snippets:      [{name, desc, code, shell}]
    keystore:      [{name, value, too_long}]
    devices:       [{ref, site_ref, hostname, serial, plat, goarch,
                     monitoring_type, os_name, description, notes: [str],
                     custom_fields, policy, patch_policy, settings, checks,
                     tasks, excluded_policies, excluded_templates,
                     lost, too_long: [str]}]

ref is the id over there. All rows but the devices also carry one, and a stamp,
the time they were created there, where the source hands these out: known.py
tells by them what is here already.

Sources that read more also deliver (others leave them out):

    url_actions:      [{name, desc, pattern, action_type, rest_method,
                        rest_body, rest_headers}]
    alert_templates:  [{name, default, fields, action, resolved_action,
                        action_rest, resolved_action_rest, lost,
                        excluded_clients, excluded_sites}]; lost names the
                        action slots set over there whose script or URL
                        action is not in the source's lists, and the
                        exclusions that name a client or site the source
                        did not list
    policies:         [{name, desc, active, enforced, defaults, alert_template,
                        patch_policy, checks, tasks, excluded_clients,
                        excluded_sites, lost}]; lost as for templates,
                        plus alert_template when its template cannot be
                        named (not listed, or its name repeats over there);
                        defaults names the DEFAULTS it is over there
    roles:            [{name, superuser, perms, unknown, clients, sites,
                        lost}]; lost names clients or sites when the role is
                        limited to one the source did not list
    users:            [{username, email, first_name, last_name, role,
                        block_dashboard_login, disabled, sso}]
    report_html, report_queries, report_templates: the reporting module's rows

Clients and sites name their server_policy, workstation_policy and
alert_template, and carry block_policy_inheritance, lost (the slots
whose name repeats over there) and too_long. Other objects are referenced by name as well: scripts as
{name, shell}, sites as [client, site], devices by ref, a task's check by the
check's ref. A check is {ref, desc, script, fields}, a task {ref, name,
fields, actions, assigned_check, custom_field, too_long}; fields holds the model
fields both sides share.

validate() is the trust boundary: the answer comes from another server, so
every value is type checked and cut to the column sizes before it is stored.
Task actions, scripts, snippets, key store entries, URL actions and reports
whose values exceed the caps here are marked too_long instead and left out by
the import. Custom field values and notes over the caps, and notes beyond 100,
are named in the too_long list of their client, site or device and listed as
left out. A row whose name repeats in another case is dropped and named under
"repeated" by import part."""

import datetime as dt
import json
import math
import time
from collections import defaultdict

import requests
from django.contrib.postgres.fields import ArrayField
from django.db import connection, models
from django.utils import timezone
from django.utils.dateparse import parse_datetime

from accounts.models import Role
from agents.models import Agent
from alerts.models import AlertTemplate
from autotasks.models import AutomatedTask
from checks.models import Check
from core.models import CustomField
from reporting.models import ReportFormatType
from ulrmm.constants import (
    POLICY_CHECK_FIELDS_TO_COPY,
    POLICY_TASK_FIELDS_TO_COPY,
    AgentMonType,
    AgentPlat,
    CustomFieldModel,
    CustomFieldType,
    GoArch,
    ScriptShell,
    URLActionRestMethod,
    URLActionType,
)
from ulrmm.utils import BodyTooLarge, capped_json
from winupdate.models import WinUpdatePolicy

TIMEOUT = 30
# the address of a source; an export file names its server the same way
URL_RE = r"^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$"
# raised when the snapshot format changes; an older snapshot is read again
SNAPSHOT_VERSION = 6
# a whole fetch ends well before the source's lock (2 h) runs out
FETCH_SECONDS = 90 * 60
# more than any fleet this importer is meant for; a bigger answer is refused
MAX_ITEMS = 20000
MAX_BODY = 1_000_000
MAX_JSON = 100_000
# task commands, script arguments and environment variables
LONG = 10_000

AUDIT_FIELDS = {"id", "created_by", "created_time", "modified_by", "modified_time"}
CHECK_FIELDS = [f for f in POLICY_CHECK_FIELDS_TO_COPY if f != "script"]
TASK_FIELDS = [
    f for f in POLICY_TASK_FIELDS_TO_COPY if f not in ("actions", "custom_field")
]
BITMASKS = (
    "run_time_bit_weekdays",
    "monthly_days_of_month",
    "monthly_months_of_year",
    "monthly_weeks_of_month",
)
# what the link step may set on an agent that still has the default
AGENT_SETTINGS = (
    "time_zone",
    "check_interval",
    "offline_time",
    "overdue_time",
    "overdue_email_alert",
    "overdue_text_alert",
    "overdue_dashboard_alert",
    "maintenance_mode",
    "block_policy_inheritance",
)


def plain_fields(model, skip=()) -> list[str]:
    return [
        f.name
        for f in model._meta.concrete_fields
        if not f.is_relation and f.name not in AUDIT_FIELDS and f.name not in skip
    ]


TEMPLATE_FIELDS = plain_fields(AlertTemplate, skip=("name",))
PATCH_FIELDS = plain_fields(WinUpdatePolicy)
FIELD_ATTRS = plain_fields(CustomField, skip=("model", "name", "type"))
# the slots of the global settings a policy can fill over there
DEFAULTS = ("default_server_policy", "default_workstation_policy")
ROLE_PERMS = [
    f.name
    for f in Role._meta.concrete_fields
    if isinstance(f, models.BooleanField) and f.name.startswith("can_")
]


class SourceError(Exception):
    pass


class NotFound(SourceError):
    pass


class NoAnswer(SourceError):
    """No usable answer (none, a server error or an unexpected body): whether
    the request took effect is unknown."""


class Refused(SourceError):
    """The key or login was refused."""


class Source:
    """One other RMM. Subclasses set SECRETS and implement fetch;
    push is only there when the source can run a command on a device."""

    # names of the secret fields the source needs
    SECRETS: tuple = ()
    # platforms push() can send an installer to
    PUSH_PLATS: tuple = ()
    # whether remove() can take the source's own agent off a device
    REMOVES = False
    # whether its answers can come from an export file, see file.py
    FILE = False
    # the import parts fetch() delivers
    PARTS: tuple = (
        "clients",
        "custom_fields",
        "scripts",
        "snippets",
        "keystore",
        "devices",
    )

    # time.monotonic() after which call() refuses, set for a fetch
    deadline = None

    def __init__(self, url: str, verify_tls: bool, options: dict, secrets: dict):
        self.base = url.rstrip("/")
        self.verify = verify_tls
        self.options = options or {}
        self.secrets = secrets or {}
        self.session = requests.Session()

    def fetch(self) -> dict:
        raise NotImplementedError

    def push(self, ref: str, plat: str, command: str, url: str = "") -> None:
        """Runs command on the device. url is the bare installer link for
        sources that can only hand a parameter to a script of their own."""
        raise SourceError("This source cannot run commands on its devices.")

    def device(self, ref: str) -> dict:
        """The source's live view of one device."""
        raise SourceError("This source cannot read a single device.")

    def remove(self, ref: str, hostname: str) -> None:
        """Uninstalls the source's agent from the device. Returns only when
        the source confirmed it."""
        raise SourceError("This source cannot remove its agent.")

    def call(self, method: str, path: str, timeout: int = TIMEOUT, **kwargs):
        """JSON of one request on the https base. Redirects are refused, so a
        key never goes to another host."""
        if self.deadline is not None and time.monotonic() > self.deadline:
            raise SourceError(
                f"reading the source took longer than {FETCH_SECONDS // 60} "
                "minutes and was stopped"
            )
        url = self.base + path
        try:
            r = self.session.request(
                method,
                url,
                timeout=timeout,
                allow_redirects=False,
                verify=self.verify,
                stream=True,
                **kwargs,
            )
        except requests.RequestException as e:
            raise NoAnswer(f"{path}: {type(e).__name__}")
        if r.status_code >= 300:
            # refused below, the body is never read
            r.close()
        if 300 <= r.status_code < 400:
            raise SourceError(f"{path} answered with a redirect")
        if r.status_code in (401, 403):
            raise Refused(f"{path}: the key or login was refused ({r.status_code})")
        if r.status_code == 404:
            raise NotFound(f"{path} answered 404")
        if r.status_code >= 500:
            # a server error can come after the work was done
            raise NoAnswer(f"{path} answered {r.status_code}")
        if r.status_code >= 400:
            raise SourceError(f"{path} answered {r.status_code}")
        if r.status_code == 204:
            r.close()
            return None
        try:
            return capped_json(r, 50 * MAX_BODY)
        except BodyTooLarge:
            raise SourceError(f"{path} answered with too much data")
        except requests.RequestException as e:
            raise NoAnswer(f"{path}: {type(e).__name__}")
        except ValueError:
            raise SourceError(f"{path} did not answer with JSON")


def _str(value, limit: int) -> str:
    if value is None or isinstance(value, (dict, list)):
        return ""
    # the database takes neither a zero byte nor half a surrogate pair
    text = str(value).replace("\x00", "")[:limit]
    return text.encode("utf-8", "replace").decode("utf-8")


def _name(value, limit: int) -> str:
    return " ".join(_str(value, limit * 2).split())[:limit]


def _stamp(value) -> str:
    """A time in UTC, "" for anything else"""
    try:
        when = parse_datetime(_str(value, 40))
        if when is None:
            return ""
        if timezone.is_naive(when):
            when = timezone.make_aware(when, dt.timezone.utc)
        return when.astimezone(dt.timezone.utc).isoformat()
    except (ValueError, OverflowError):
        return ""


def _ident(row) -> dict:
    return {"ref": _str(row.get("ref"), 255), "stamp": _stamp(row.get("stamp"))}


def _list(value, what: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise SourceError(f"{what} is not a list")
    if len(value) > MAX_ITEMS:
        raise SourceError(f"more than {MAX_ITEMS} {what}")
    return [v for v in value if isinstance(v, dict)]


def _strings(value, limit: int, count: int = 100) -> list[str]:
    if not isinstance(value, list):
        return []
    return [_str(v, limit) for v in value[:count] if v is not None]


def _too_long(value, limit: int, count: int = 100) -> bool:
    """Whether _str or _strings would cut value."""
    if isinstance(value, list):
        return len(value) > count or any(_too_long(v, limit) for v in value)
    return isinstance(value, str) and len(value.replace("\x00", "")) > limit


def _fields(value) -> dict:
    # custom field values by field name; lists stay lists (multiple choice)
    if not isinstance(value, dict):
        return {}
    ret = {}
    for k, v in list(value.items())[:MAX_ITEMS]:
        key = _name(k, 100)
        if not key or v is None or v == "":
            continue
        if isinstance(v, bool):
            ret[key] = v
        elif isinstance(v, list):
            ret[key] = _strings(v, 255, MAX_ITEMS)
        elif not _too_long(v, MAX_BODY):
            ret[key] = _str(v, MAX_BODY)
    return ret


def _long_fields(value) -> list[str]:
    # the custom field values _fields leaves out
    if not isinstance(value, dict):
        return []
    return [
        f"custom field {_name(k, 100)}"
        for k, v in list(value.items())[:MAX_ITEMS]
        if _too_long(v, MAX_BODY) and not isinstance(v, list)
    ]


def _choice(value, choices, default: str) -> str:
    value = _str(value, 30).lower()
    return value if value in choices else default


def _int(value, low: int = -(2**63), high: int = 2**63 - 1):
    ok = isinstance(value, int) and not isinstance(value, bool)
    return value if ok and low <= value <= high else None


def _value(field, value):
    """value checked against a model field; None when it does not fit"""
    if value is None:
        return None
    if isinstance(field, ArrayField):
        if not isinstance(value, list):
            return None
        items = (_value(field.base_field, v) for v in value[:MAX_ITEMS])
        return [v for v in items if v is not None]
    if isinstance(field, models.BooleanField):
        return value if isinstance(value, bool) else None
    if isinstance(field, models.IntegerField):
        # what the column can hold
        kind = field.get_internal_type()
        return _int(value, *connection.ops.integer_field_range(kind))
    if isinstance(field, models.FloatField):
        ok = isinstance(value, (int, float)) and not isinstance(value, bool)
        return float(value) if ok and math.isfinite(value) else None
    if isinstance(field, models.JSONField):
        return _json(value)
    if isinstance(field, models.DateTimeField):
        return _str(value, 40) if isinstance(value, str) else None
    if isinstance(field, models.CharField):
        return _str(value, field.max_length or 255) if isinstance(value, str) else None
    if isinstance(field, models.TextField):
        return _str(value, MAX_BODY) if isinstance(value, str) else None
    return None


def _json(value):
    if not isinstance(value, (dict, list)):
        return None
    try:
        return value if len(json.dumps(value)) <= MAX_JSON else None
    except (TypeError, ValueError):
        return None


def _clean(model, names, row) -> dict:
    # the fields both sides share; what is missing or does not fit is left out
    if not isinstance(row, dict):
        return {}
    ret = {}
    for name in names:
        value = _value(model._meta.get_field(name), row.get(name))
        if value is not None:
            ret[name] = value
    return ret


ACTION_SLOTS = ("action", "resolved_action", "action_rest", "resolved_action_rest")
EXCLUSIONS = ("excluded_clients", "excluded_sites")


def _script(value):
    if not isinstance(value, dict) or not (name := _name(value.get("name"), 255)):
        return None
    return {"name": name, "shell": _choice(value.get("shell"), ScriptShell.values, "")}


def _names(value, limit: int = 255) -> list[str]:
    # exclusions and role limits: cut short, they would grant more
    names = _strings(value, limit * 2, MAX_ITEMS)
    return [n for n in (_name(v, limit) for v in names) if n]


def _pairs(value) -> list[list[str]]:
    # [client, site] names
    if not isinstance(value, list):
        return []
    ret = []
    for v in value[:MAX_ITEMS]:
        if isinstance(v, list) and len(v) == 2:
            pair = [_name(v[0], 255), _name(v[1], 255)]
            if all(pair):
                ret.append(pair)
    return ret


def _cut(a) -> bool:
    # what _action would cut of a task action
    return isinstance(a, dict) and any(
        _too_long(a.get(k), LONG) for k in ("script_args", "env_vars", "command")
    )


def _action(a) -> dict | None:
    kind = a.get("type") if isinstance(a, dict) else None
    common = {"timeout": _int(a.get("timeout")) if kind else None}
    if kind == "script":
        return {
            "type": "script",
            "script": _script(a.get("script")),
            "name": _name(a.get("name"), 255),
            "script_args": _strings(a.get("script_args"), LONG),
            "env_vars": _strings(a.get("env_vars"), LONG),
            "run_as_user": a.get("run_as_user") is True,
            **common,
        }
    if kind == "cmd":
        return {
            "type": "cmd",
            "command": _str(a.get("command"), LONG),
            "shell": _str(a.get("shell"), 255) or None,
            "run_as_user": a.get("run_as_user") is True,
            **common,
        }
    return None


def _trimmed(model, fields: dict) -> dict:
    """Strings trimmed as the model's serializer stores them (char and text
    fields, the items of array fields), so a stored row equals its source."""
    ret = {}
    for name, value in fields.items():
        if isinstance(value, str):
            value = value.strip()
        elif isinstance(model._meta.get_field(name), ArrayField):
            value = [v.strip() if isinstance(v, str) else v for v in value]
        ret[name] = value
    return ret


def _checks(value) -> list[dict]:
    ret = []
    for c in _list(value, "checks"):
        fields = _trimmed(Check, _clean(Check, CHECK_FIELDS, c.get("fields")))
        if fields.get("check_type"):
            ret.append(
                {
                    "ref": _str(c.get("ref"), 40),
                    "desc": _name(c.get("desc"), 255) or fields["check_type"],
                    "script": _script(c.get("script")),
                    "fields": fields,
                }
            )
    return ret


def _tasks(value) -> list[dict]:
    ret = []
    for t in _list(value, "tasks"):
        fields = _clean(AutomatedTask, TASK_FIELDS, t.get("fields"))
        if not fields.get("name"):
            continue
        for name in BITMASKS:
            # the other side keeps 0 in the masks a task type does not use
            if fields.get(name) == 0:
                del fields[name]
        actions = t.get("actions") if isinstance(t.get("actions"), list) else []
        ret.append(
            {
                "ref": _str(t.get("ref"), 40),
                "name": _name(fields["name"], 255),
                "fields": fields,
                "actions": [a for a in map(_action, actions[:100]) if a],
                "too_long": len(actions) > 100 or any(map(_cut, actions)),
                "assigned_check": _str(t.get("assigned_check"), 40),
                "custom_field": _name(t.get("custom_field"), 100),
            }
        )
    return ret


def _patch(value) -> dict | None:
    return _clean(WinUpdatePolicy, PATCH_FIELDS, value) or None


def _unique(rows, key: str, repeated: list, fold=str.lower) -> list[dict]:
    seen, ret = set(), []
    for row in rows:
        if row[key] and fold(row[key]) not in seen:
            seen.add(fold(row[key]))
            ret.append(row)
        elif row[key]:
            repeated.append(row[key])
    return ret


def _over(row, *names: str) -> bool:
    return any(_too_long(row.get(n), MAX_BODY) for n in names)


def _more(data, repeated) -> dict:
    """The parts beyond clients, scripts and devices."""
    url_actions = _unique(
        (
            {
                **_ident(u),
                "name": _name(u.get("name"), 255),
                "desc": _str(u.get("desc"), MAX_BODY),
                "pattern": _str(u.get("pattern"), MAX_BODY),
                "action_type": _choice(
                    u.get("action_type"), URLActionType.values, "web"
                ),
                "rest_method": _choice(
                    u.get("rest_method"), URLActionRestMethod.values, "post"
                ),
                "rest_body": _str(u.get("rest_body"), MAX_BODY),
                "rest_headers": _str(u.get("rest_headers"), MAX_BODY),
                "too_long": _over(u, "desc", "pattern", "rest_body", "rest_headers"),
            }
            for u in _list(data.get("url_actions"), "URL actions")
        ),
        "name",
        repeated["url_actions"],
    )

    templates = _unique(
        (
            {
                **_ident(t),
                "name": _name(t.get("name"), 100),
                "default": t.get("default") is True,
                "fields": _clean(AlertTemplate, TEMPLATE_FIELDS, t.get("fields")),
                "action": _script(t.get("action")),
                "resolved_action": _script(t.get("resolved_action")),
                "action_rest": _name(t.get("action_rest"), 255),
                "resolved_action_rest": _name(t.get("resolved_action_rest"), 255),
                "lost": [
                    s
                    for s in _strings(t.get("lost"), 40)
                    if s in ACTION_SLOTS + EXCLUSIONS
                ],
                "excluded_clients": _names(t.get("excluded_clients")),
                "excluded_sites": _pairs(t.get("excluded_sites")),
            }
            for t in _list(data.get("alert_templates"), "alert templates")
        ),
        "name",
        repeated["alert_templates"],
    )

    policies = _unique(
        (
            {
                **_ident(p),
                "name": _name(p.get("name"), 255),
                "desc": _name(p.get("desc"), 255),
                "active": p.get("active") is True,
                "enforced": p.get("enforced") is True,
                "defaults": [
                    k for k in _strings(p.get("defaults"), 40) if k in DEFAULTS
                ],
                "alert_template": _name(p.get("alert_template"), 100),
                "patch_policy": _patch(p.get("patch_policy")),
                "checks": _checks(p.get("checks")),
                "tasks": _tasks(p.get("tasks")),
                "excluded_clients": _names(p.get("excluded_clients")),
                "excluded_sites": _pairs(p.get("excluded_sites")),
                "lost": [
                    s
                    for s in _strings(p.get("lost"), 40)
                    if s in EXCLUSIONS + ("alert_template",)
                ],
            }
            for p in _list(data.get("policies"), "policies")
        ),
        "name",
        repeated["policies"],
    )

    roles = []
    for r in _list(data.get("roles"), "roles"):
        fields = r.get("fields") if isinstance(r.get("fields"), dict) else {}
        theirs = {
            k for k, v in fields.items() if k.startswith("can_") and isinstance(v, bool)
        }
        roles.append(
            {
                **_ident(r),
                "name": _name(r.get("name"), 255),
                "superuser": fields.get("is_superuser") is True,
                "perms": {k: fields[k] for k in ROLE_PERMS if k in theirs},
                "unknown": len(theirs - set(ROLE_PERMS)),
                "clients": _names(r.get("clients")),
                "sites": _pairs(r.get("sites")),
                "lost": [
                    s for s in _strings(r.get("lost"), 40) if s in ("clients", "sites")
                ],
            }
        )

    users = _unique(
        (
            {
                **_ident(u),
                "username": _name(u.get("username"), 150),
                "email": _name(u.get("email"), 254),
                "first_name": _name(u.get("first_name"), 150),
                "last_name": _name(u.get("last_name"), 150),
                "role": _name(u.get("role"), 255),
                "block_dashboard_login": u.get("block_dashboard_login") is True,
                "disabled": u.get("is_active") is False,
                "sso": bool(u.get("social_accounts")),
            }
            for u in _list(data.get("users"), "users")
        ),
        "username",
        repeated["users"],
    )

    html = _unique(
        (
            {
                **_ident(h),
                "name": _name(h.get("name"), 200),
                "html": _str(h.get("html"), MAX_BODY),
                "too_long": _over(h, "html"),
            }
            for h in _list(data.get("report_html"), "report HTML templates")
        ),
        "name",
        repeated["reports"],
    )
    queries = _unique(
        (
            {
                **_ident(q),
                "name": _name(q.get("name"), 50),
                "json_query": _json(q.get("json_query")),
                "too_long": _json(q.get("json_query")) is None,
            }
            for q in _list(data.get("report_queries"), "report data queries")
        ),
        "name",
        repeated["reports"],
    )
    reports = _unique(
        (
            {
                **_ident(t),
                "name": _name(t.get("name"), 200),
                "template_md": _str(t.get("template_md"), MAX_BODY),
                "template_css": _str(t.get("template_css"), MAX_BODY),
                "type": _choice(t.get("type"), ReportFormatType.values, "markdown"),
                "template_variables": _str(t.get("template_variables"), MAX_BODY),
                "depends_on": _strings(t.get("depends_on"), 20),
                "template_html": _name(t.get("template_html"), 200),
                "too_long": _over(
                    t, "template_md", "template_css", "template_variables"
                ),
            }
            for t in _list(data.get("report_templates"), "report templates")
        ),
        "name",
        repeated["reports"],
    )
    return {
        "url_actions": url_actions,
        "alert_templates": templates,
        "policies": policies,
        "roles": _unique(roles, "name", repeated["roles"]),
        "users": users,
        "report_html": html,
        "report_queries": queries,
        "report_templates": reports,
    }


ASSIGNED = ("server_policy", "workstation_policy", "alert_template")


def _assigned(row) -> dict:
    return {
        "server_policy": _name(row.get("server_policy"), 255),
        "workstation_policy": _name(row.get("workstation_policy"), 255),
        "alert_template": _name(row.get("alert_template"), 100),
        "block_policy_inheritance": row.get("block_policy_inheritance") is True,
        # set over there, but its name repeats there
        "lost": [s for s in _strings(row.get("lost"), 40) if s in ASSIGNED],
    }


def validate(data) -> dict:
    if not isinstance(data, dict):
        raise SourceError("the source gave no data")
    # {import part: names left out because another row has the name}
    repeated = defaultdict(list)
    clients, seen = [], set()
    for c in _list(data.get("clients"), "clients"):
        name = _name(c.get("name"), 255)
        if name.lower() in seen:
            repeated["clients"].append(name)
            continue
        if not name:
            continue
        seen.add(name.lower())
        sites, site_names = [], set()
        for s in _list(c.get("sites"), "sites"):
            sname = _name(s.get("name"), 255)
            if sname.lower() in site_names:
                repeated["clients"].append(f"{name} / {sname}")
                continue
            if not sname:
                continue
            site_names.add(sname.lower())
            sites.append(
                {
                    **_ident(s),
                    "name": sname,
                    "custom_fields": _fields(s.get("custom_fields")),
                    "too_long": _long_fields(s.get("custom_fields")),
                    **_assigned(s),
                }
            )
        clients.append(
            {
                **_ident(c),
                "name": name,
                "custom_fields": _fields(c.get("custom_fields")),
                "too_long": _long_fields(c.get("custom_fields")),
                "sites": sites,
                **_assigned(c),
            }
        )

    fields, seen = [], set()
    for f in _list(data.get("custom_fields"), "custom fields"):
        name = _name(f.get("name"), 100)
        model = _choice(f.get("model"), CustomFieldModel.values, "")
        if name and (model, name.lower()) in seen:
            repeated["custom_fields"].append(f"{model}: {name}")
        elif name and model:
            seen.add((model, name.lower()))
            fields.append(
                {
                    **_ident(f),
                    "model": model,
                    "name": name,
                    "type": _choice(f.get("type"), CustomFieldType.values, "text"),
                    **_clean(CustomField, FIELD_ATTRS, f),
                }
            )

    scripts, seen = [], set()
    for s in _list(data.get("scripts"), "scripts"):
        name = _name(s.get("name"), 255)
        shell = _choice(s.get("shell"), ScriptShell.values, "powershell")
        if not name:
            continue
        if (name.lower(), shell) in seen:
            repeated["scripts"].append(name)
            continue
        seen.add((name.lower(), shell))
        timeout = s.get("timeout")
        scripts.append(
            {
                **_ident(s),
                "name": name,
                "description": _str(s.get("description"), MAX_BODY),
                "shell": shell,
                "category": _name(s.get("category"), 100),
                "args": _strings(s.get("args"), 1000),
                "env_vars": _strings(s.get("env_vars"), 1000),
                "body": _str(s.get("body"), MAX_BODY),
                "timeout": (
                    min(timeout, 86400)
                    if isinstance(timeout, int)
                    and not isinstance(timeout, bool)
                    and timeout >= 1
                    else 90
                ),
                "platforms": [
                    p for p in _strings(s.get("platforms"), 20) if p in AgentPlat.values
                ],
                "run_as_user": s.get("run_as_user") is True,
                "syntax": _str(s.get("syntax"), MAX_BODY),
                "favorite": s.get("favorite") is True,
                "hidden": s.get("hidden") is True,
                "too_long": _too_long(s.get("args"), 1000)
                or _too_long(s.get("env_vars"), 1000)
                or _too_long(s.get("body"), MAX_BODY),
            }
        )

    snippets = []
    for s in _list(data.get("snippets"), "snippets"):
        name = _name(s.get("name"), 40)
        if name:
            snippets.append(
                {
                    **_ident(s),
                    "name": name,
                    "desc": _name(s.get("desc"), 50),
                    "code": _str(s.get("code"), MAX_BODY),
                    "too_long": _over(s, "code"),
                    "shell": _choice(s.get("shell"), ScriptShell.values, "powershell"),
                }
            )

    keystore = []
    for k in _list(data.get("keystore"), "keystore entries"):
        name = _name(k.get("name"), 25)
        if name:
            keystore.append(
                {
                    **_ident(k),
                    "name": name,
                    "value": _str(k.get("value"), MAX_BODY),
                    "too_long": _too_long(k.get("value"), MAX_BODY),
                }
            )

    devices, refs = [], set()
    for d in _list(data.get("devices"), "devices"):
        ref = _str(d.get("ref"), 255)
        hostname = _name(d.get("hostname"), 255)
        if not ref or not hostname or ref in refs:
            continue
        refs.add(ref)
        notes = d.get("notes") if isinstance(d.get("notes"), list) else []
        too_long = _long_fields(d.get("custom_fields")) + [
            f"note {i}" for i, n in enumerate(notes[:100], 1) if _too_long(n, MAX_BODY)
        ]
        if len(notes) > 100:
            too_long.append(f"notes after the first 100 ({len(notes) - 100})")
        devices.append(
            {
                "ref": ref,
                "site_ref": _str(d.get("site_ref"), 255),
                "hostname": hostname,
                "serial": _name(d.get("serial"), 255),
                "plat": _choice(d.get("plat"), AgentPlat.values, ""),
                "goarch": _choice(d.get("goarch"), GoArch.values, ""),
                "monitoring_type": _choice(
                    d.get("monitoring_type"), AgentMonType.values, ""
                ),
                "os_name": _name(d.get("os_name"), 255),
                "description": _str(d.get("description"), 255),
                "notes": [
                    n
                    for n in _strings(
                        [n for n in notes[:100] if not _too_long(n, MAX_BODY)],
                        MAX_BODY,
                    )
                    if n.strip()
                ],
                "custom_fields": _fields(d.get("custom_fields")),
                "policy": _name(d.get("policy"), 255),
                "patch_policy": _patch(d.get("patch_policy")),
                "settings": _clean(Agent, AGENT_SETTINGS, d.get("settings")),
                "checks": _checks(d.get("checks")),
                "tasks": _tasks(d.get("tasks")),
                "excluded_policies": _names(d.get("excluded_policies")),
                "excluded_templates": _names(d.get("excluded_templates"), 100),
                # its policy over there, whose name repeats there
                "lost": [s for s in _strings(d.get("lost"), 40) if s == "policy"],
                "too_long": too_long,
            }
        )

    return {
        "version": SNAPSHOT_VERSION,
        "clients": clients,
        "custom_fields": fields,
        "scripts": scripts,
        # placeholders in scripts name these two, and there the case counts
        "snippets": _unique(snippets, "name", repeated["snippets"], str),
        "keystore": _unique(keystore, "name", repeated["keystore"], str),
        "devices": devices,
        **_more(data, repeated),
        "repeated": {part: names for part, names in repeated.items() if names},
    }

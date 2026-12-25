# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Preview and import of a source's snapshot.

Nothing that exists is overwritten. A row of the source keeps the object it
was matched with or that was created for it, by its id over there, also when
either side is renamed (known.py). The first time the name decides: clients
and sites by name, custom fields by model and name, scripts by name and shell,
users by user name, everything else by name. A row whose name belongs here to
another object of the source is left out. Matched rows keep their values; only
empty custom field values are filled in, and empty policy and alert template
slots of clients and sites, with a policy or template the same run created. A
policy this source created gets the checks, tasks and alert template it was
created without once their scripts, custom fields or checks are here; what
this source created there once is never added again, so a check or task
deleted or renamed here stays so. Apart from that, running an import twice
adds nothing. Imported users only get a role this source created
(ImportSource.created).

What would act on devices arrives switched off unless the import is told to
activate it: policies, alert templates, and the devices' own checks, tasks
and patch policies, which link.py holds back until they are released.

Objects point at each other by name in the snapshot and are resolved the same
way. An object whose reference does not resolve, or that this installation
refuses, is left out with the reason."""

from collections import Counter, defaultdict
from functools import partial

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import transaction
from django.utils import timezone as djangotime

from accounts.models import User
from agents.models import Agent
from alerts.models import AlertTemplate
from alerts.serializers import AlertTemplateSerializer
from alerts.tasks import cache_agents_alert_template
from automation.models import Policy
from automation.serializers import PolicySerializer
from clients.models import Client, ClientCustomField, Site, SiteCustomField
from core.models import CoreSettings, CustomField, GlobalKVStore
from core.serializers import URLActionSerializer
from logs.models import AuditLog
from reporting.serializers import (
    ReportDataQuerySerializer,
    ReportHTMLTemplateSerializer,
    ReportTemplateSerializer,
)
from scripts.models import Script, ScriptSnippet
from ulrmm.constants import (
    AuditActionType,
    AuditObjType,
    CustomFieldModel,
    CustomFieldType,
)

from . import build, link
from .known import KINDS, Known
from .models import ImportedDevice

PARTS = (
    "clients",
    "custom_fields",
    "scripts",
    "snippets",
    "keystore",
    "url_actions",
    "alert_templates",
    "policies",
    "roles",
    "users",
    "reports",
    "devices",
)
# names listed per part in the preview
SHOWN = 200
USERS_NOTE = (
    "Users are created inactive without a password. An administrator activates "
    "each one and sets a password; second factors are set up again."
)
# a user whose role was not taken comes without one: no rights until assigned
NO_ROLE = "the role was not taken over, assign one before activating the user"
# a role of the same name here may grant more than the one over there
FOREIGN_ROLE = (
    "the role of that name here is not recorded as created by this source; "
    "check its rights and assign it by hand before activating the user"
)
LIMIT_LOST = (
    "it is limited to a client or site the source did not list, here it would "
    "see more"
)
BLOCK_LEFT_OUT = (
    "it blocks policy inheritance over there; the import does not change what "
    "is here, set it by hand"
)
REPEATED = (
    "another one over there has the same name in other letters, here they would "
    "be one; take it over by hand"
)
TEMPLATE_LOST = (
    "its alert template over there is not in the source's list, set one here"
)
SERVER_ACTION = (
    "it runs a script on this server, so the template always comes switched off; "
    "switch it on in the Alerts Manager, and allow server scripts in the Global "
    "Settings"
)
# one permission over there, more than one here
SPLIT_PERMS = (
    (
        "can_manage_winupdates",
        ("can_approve_patches", "can_install_patches_now"),
        "approve and install Windows updates",
    ),
    (
        "can_manage_automation_policies",
        ("can_manage_patch_policies",),
        "edit patch policies",
    ),
)
ENV_DROPPED = "no script gets a variable of that name from here"
NO_SITE = (
    "its client or site is not here; import the clients and then the devices "
    "again, or it never links on its own"
)
LINKED_ALREADY = (
    "the device is managed here already and got its data when it linked; add it "
    "by hand if you want it"
)
# the other types keep any value as text
STRICT_TYPES = (
    CustomFieldType.NUMBER,
    CustomFieldType.DATETIME,
    CustomFieldType.CHECKBOX,
)
SPLIT_PERM = "a permission of its own here, set it if the role needs it"
# what a row is known by, no field of the object
IDENT = ("ref", "stamp")
POLICY_SLOTS = ("server_policy", "workstation_policy")
EXCLUSION_LOST = (
    "it excludes a client or site the source did not list, so the import "
    "assigns it nowhere; assign it here by hand"
)
# a client, site or default slot the import filled, listed under "filled"
SLOT_FILLED = "set to {}, which this import created; it takes effect {}"
ACTIVE_HERE = (
    "it is switched on here, so what it still lacks would run at once; import "
    "with everything switched on, or switch it off first"
)
# in ImportSource.created["policy <pk>"] once this source set that template
TEMPLATE = "alert template"


def _key(*names) -> tuple:
    return tuple(n.lower() for n in names)


def _site_names(known) -> dict:
    # site ref -> (client name, site name)
    return {s["ref"]: names for names, s in known.listed("site") if s["ref"]}


def _default_template(snap) -> dict:
    # {slot of the global settings: name over there}
    rows = snap.get("alert_templates", [])
    return {"alert_template": t["name"] for t in rows if t["default"]}


def _default_policies(snap) -> dict:
    return {
        k.removeprefix("default_"): p["name"]
        for p in snap.get("policies", [])
        for k in p["defaults"]
    }


def _part(new: list[str], existing: list[str], gone: list, skipped=()) -> dict:
    """gone: objects left out as a whole, neither new nor existing; the other
    skipped entries are parts of objects counted as usual."""
    skipped = [*gone, *skipped]
    return {
        "total": len(new) + len(existing) + len(gone),
        "new_count": len(new),
        "new": new[:SHOWN],
        "existing_count": len(existing),
        "existing": existing[:SHOWN],
        "skipped_count": len(skipped),
        "skipped": skipped[:SHOWN],
    }


def _name(kind: str, names) -> str:
    """How the lists show a row."""
    if kind in REPORT_NAMES:
        return f"{REPORT_NAMES[kind]}: {names[0]}"
    if kind == "script":
        return names[0]
    return (": " if kind == "custom_field" else " / ").join(names)


def _split(known, kinds) -> tuple[list, list, list]:
    """The rows of these kinds as the preview lists them: new, here, left out"""
    new, existing, gone = [], [], []
    for kind in kinds:
        for names, _ in known.listed(kind):
            name = _name(kind, names)
            if why := known.why(kind, *names):
                gone.append(_skip(name, why))
            elif known.new(kind, *names):
                new.append(name)
            else:
                mine = known.renamed(kind, *names)
                existing.append(f"{name} (here: {mine})" if mine else name)
    return new, existing, gone


def _counted(known, kinds, skipped=()) -> dict:
    return _part(*_split(known, kinds), skipped)


def _skip(name: str, reason: str) -> dict:
    return {"name": name, "reason": reason}


def _own(source, part: str) -> list[int]:
    return (source.created or {}).get(part, [])


def _remember(source, part: str, *values) -> None:
    # written in the part's transaction: a rolled back part forgets it in the
    # database; source.created keeps it, but the failed run ends right there
    source.created = {**(source.created or {}), part: [*_own(source, part), *values]}
    type(source).objects.filter(pk=source.pk).update(created=source.created)


def _child(row) -> str:
    """A check or task of a snapshot policy: its id over there, else the name
    the match goes by."""
    kind, name = ("check", row["desc"]) if "desc" in row else ("task", row["name"])
    return f"{kind} {row['ref']}" if row["ref"] else f"{kind}: {name.lower()}"


def _done(source, policy):
    """What this source created in its policy (_child and TEMPLATE); None for
    a policy imported before that was recorded, which is never completed."""
    return (source.created or {}).get(f"policy {policy.pk}")


def _template_open(source, policy) -> bool:
    done = _done(source, policy)
    return (
        policy.alert_template_id is None and done is not None and TEMPLATE not in done
    )


def _exclusion_lost(row, known) -> bool:
    return (
        any(k in row.get("lost", ()) for k in ("excluded_clients", "excluded_sites"))
        or any(not known.lists("client", n) for n in row["excluded_clients"])
        or any(not known.lists("site", c, s) for c, s in row["excluded_sites"])
    )


def _assignment(row) -> str:
    return f"{row['name']}: clients and sites"


def _blocked(known) -> set:
    # templates with a lost exclusion reach no client or site, not even
    # through a policy
    return {
        t["name"].lower()
        for _, t in known.listed("alert_template")
        if _exclusion_lost(t, known)
    }


def _policy_template(p) -> str:
    return f"{p['name']}: alert template {p['alert_template']}"


def _owned(known, prefix: str, checks, tasks, present=()) -> list[dict]:
    """What of the checks and tasks of a policy or device is left out.
    present: refs of checks that are here already"""

    def script(ref) -> bool:
        return bool(ref) and known.has("script", ref["name"], ref["shell"])

    skipped = []
    for row in checks:
        if why := build.missing(row, "checks", script):
            skipped.append(_skip(f"{prefix}{row['desc']}", why))
    refs = {c["ref"] for c in checks if not build.missing(c, "checks", script)} | set(
        present
    )
    for row in tasks:
        why = build.missing(row, "tasks", script)
        if not why and row["assigned_check"] and row["assigned_check"] not in refs:
            why = "its check was not imported"
        if (
            not why
            and row["custom_field"]
            and not known.has("custom_field", "agent", row["custom_field"])
        ):
            why = f"custom field {row['custom_field']} is not here"
        if not why and build.is_onboarding(row):
            why = build.ONBOARDING
        if why:
            skipped.append(_skip(f"{prefix}{row['name']}", why))
    return skipped


def _too_long(row, known) -> str:
    return build.TOO_LONG if row["too_long"] else ""


def _template_missing(t, known) -> str:
    for prefix in ("", "resolved_"):
        script, hook = t[f"{prefix}action"], t[f"{prefix}action_rest"]
        rest = t["fields"].get(f"{prefix}action_type") == "rest"
        if rest and hook and not known.has("url_action", hook):
            return f"URL action {hook} is not here"
        if (
            not rest
            and script
            and not known.has("script", script["name"], script["shell"])
        ):
            return f"script {script['name']} is not here"
        if denied := build.denied_env(t["fields"].get(f"{prefix}action_env_vars")):
            return build.env_text(denied)
    return _unplaced(t, known)


def _unplaced(row, known) -> str:
    """Why a new policy or template waits: an excluded client or site of the
    snapshot that is not here yet; created without it, it would apply there.
    Another name never comes, see _exclusion_lost."""
    lost = [
        n
        for n in row["excluded_clients"]
        if known.lists("client", n) and not known.has("client", n)
    ] + [
        f"{c} / {s}"
        for c, s in row["excluded_sites"]
        if known.lists("site", c, s) and not known.has("site", c, s)
    ]
    return f"it excludes {lost[0]}, which is not here yet" if lost else ""


def _lost_actions(t) -> list[dict]:
    """Actions set over there whose script or URL action the source did not
    list; the template comes without them. Also those that run on the server."""
    ret = []
    for prefix, shown in (("", "failure action"), ("resolved_", "resolved action")):
        if t["fields"].get(f"{prefix}action_type") == "server":
            ret.append(_skip(f"{t['name']}: {shown}", SERVER_ACTION))
        rest = t["fields"].get(f"{prefix}action_type") == "rest"
        slot = f"{prefix}action_rest" if rest else f"{prefix}action"
        if slot in t.get("lost", ()):
            what = "URL action" if rest else "script"
            ret.append(
                _skip(
                    f"{t['name']}: {shown}",
                    f"its {what} is not in the source's list, set one here",
                )
            )
    return ret


def _split_perms(r) -> list[dict]:
    return [
        _skip(f"{r['name']}: {what}", SPLIT_PERM)
        for theirs, mine, what in SPLIT_PERMS
        if r["perms"].get(theirs) and any(p not in r["perms"] for p in mine)
    ]


def _role_missing(r, known) -> str:
    if r["superuser"]:
        return "a superuser role, give these rights here by hand"
    if r.get("lost"):
        return LIMIT_LOST
    # a restriction that does not resolve would let the role see more
    for name in r["clients"]:
        if not known.has("client", name):
            return f"client {name} is not here"
    for c, s in r["sites"]:
        if not known.has("site", c, s):
            return f"site {c} / {s} is not here"
    return ""


# kind: shown name of the reporting rows
REPORT_NAMES = {
    "report_html": "HTML template",
    "report_query": "Data query",
    "report_template": "Report",
}


def _report_missing(row, known) -> str:
    linked = row["template_html"]
    if not row["too_long"] and linked and not known.has("report_html", linked):
        return f"HTML template {linked} is not here"
    return _too_long(row, known)


def _role_lost(u, known, own: list) -> str:
    """Why an imported user comes without its role. own: pks of the roles this
    source created"""
    if (pk := known.pk("role", u["role"])) is not None:
        return "" if pk in own else FOREIGN_ROLE
    return "" if known.has("role", u["role"]) else NO_ROLE


# kind: (row, known) -> why a new row is left out, in the order of the import
MISSING = {
    "script": _too_long,
    "snippet": _too_long,
    "keystore": _too_long,
    "url_action": _too_long,
    "alert_template": _template_missing,
    "policy": _unplaced,
    "role": _role_missing,
    "report_html": _too_long,
    "report_query": _too_long,
    "report_template": _report_missing,
}


def _left_out(known, kind: str, names, row) -> str:
    return known.why(kind, *names) or (
        MISSING[kind](row, known) if kind in MISSING else ""
    )


def _fresh(known, kind: str, skip):
    """The rows of a kind to create now; the ones left out go to skip."""
    for names, row in known.each(known.listed(kind)):
        if known.pk(kind, *names) is not None:
            continue
        if why := _left_out(known, kind, names, row):
            skip(_name(kind, names), why)
        else:
            yield names, row


def _plan_more(source, known) -> dict:
    snap = known.snap
    templates = snap.get("alert_templates", [])
    policies = snap.get("policies", [])
    roles = snap.get("roles", [])
    new_users = [u for u in snap.get("users", []) if known.new("user", u["username"])]
    blocked = _blocked(known)
    t_skip = [
        lost
        for t in templates
        if known.new("alert_template", t["name"])
        for lost in _lost_actions(t)
    ]
    t_skip += [
        _skip(_assignment(t), EXCLUSION_LOST)
        for t in templates
        if t["name"].lower() in blocked and known.has("alert_template", t["name"])
    ] + _slots_lost(known, ("alert_template",))
    p_skip, to_complete = [], []
    own_policies = Policy.objects.in_bulk(_own(source, "policies"))
    for p in policies:
        if known.why("policy", p["name"]):
            continue
        prefix = f"{p['name']}: "
        slot_empty = True
        new = known.new("policy", p["name"])
        gets = (
            known.has("alert_template", p["alert_template"])
            and p["alert_template"].lower() not in blocked
        )
        if new:
            p_skip += _owned(known, prefix, p["checks"], p["tasks"])
        elif (
            policy := own_policies.get(known.pk("policy", p["name"]))
        ) and policy.active:
            slot_empty = False
            if _incomplete(source, policy, p):
                p_skip.append(_skip(p["name"], ACTIVE_HERE))
        elif policy:
            checks, tasks, present = _still_missing(source, policy, p)
            skipped = _owned(known, prefix, checks, tasks, present)
            slot_empty = _template_open(source, policy)
            missing = [s for s in skipped if s["reason"] != build.ONBOARDING]
            if (slot_empty and gets) or len(checks) + len(tasks) > len(missing):
                to_complete.append(p["name"])
            p_skip += skipped
        else:
            slot_empty = False
        if slot_empty and p["alert_template"].lower() in blocked:
            p_skip.append(_skip(_policy_template(p), EXCLUSION_LOST))
        elif slot_empty and "alert_template" in p["lost"]:
            p_skip.append(_skip(f"{p['name']}: alert template", TEMPLATE_LOST))
        elif new and p["alert_template"] and not gets:
            p_skip.append(_skip(_policy_template(p), "it is not here"))
        if _exclusion_lost(p, known):
            p_skip.append(_skip(_assignment(p), EXCLUSION_LOST))
    p_skip += _slots_lost(known, POLICY_SLOTS)
    own_roles = _own(source, "roles")
    # what the new ones would be assigned to, and what is switched on over
    # there but not here: the import leaves it off for a review
    new_templates = {
        t["name"].lower() for t in templates if known.new("alert_template", t["name"])
    }
    new_policies = {
        p["name"].lower()
        for p in policies
        if known.new("policy", p["name"]) and not _exclusion_lost(p, known)
    }

    def off(kind: str, model, rows, on, **active) -> list[str]:
        here = set(model.objects.filter(**active).values_list("pk", flat=True))
        return [
            r["name"]
            for r in rows
            if on(r)
            and not known.why(kind, r["name"])
            and known.pk(kind, r["name"]) not in here
        ]

    return {
        "url_actions": _counted(known, ["url_action"]),
        "alert_templates": {
            **_counted(known, ["alert_template"], t_skip),
            **_shown(
                "assigned",
                _slots_planned(
                    known,
                    ("alert_template",),
                    _default_template(snap),
                    new_templates - blocked,
                ),
            ),
            **_shown(
                "review",
                off(
                    "alert_template",
                    AlertTemplate,
                    templates,
                    lambda t: t["fields"].get("is_active", True),
                    is_active=True,
                ),
            ),
        },
        "policies": {
            **_counted(known, ["policy"], p_skip),
            # created by this source earlier, now gets what it still lacked
            **_shown("to_complete", to_complete),
            **_shown(
                "assigned",
                _slots_planned(
                    known, POLICY_SLOTS, _default_policies(snap), new_policies
                ),
            ),
            **_shown(
                "review",
                off("policy", Policy, policies, lambda p: p["active"], active=True),
            ),
        },
        "roles": {
            **_counted(
                known,
                ["role"],
                [
                    split
                    for r in roles
                    if known.new("role", r["name"])
                    for split in _split_perms(r)
                ],
            ),
            "unknown_permissions": sum(r["unknown"] for r in roles),
        },
        "users": {
            **_counted(
                known,
                ["user"],
                [
                    _skip(f"{u['username']}: role {u['role']}", why)
                    for u in new_users
                    if u["role"] and (why := _role_lost(u, known, own_roles))
                ],
            ),
            "note": USERS_NOTE,
            **{
                k: v
                for mark in ("disabled", "sso")
                for k, v in _shown(
                    mark, [u["username"] for u in new_users if u[mark]]
                ).items()
            },
        },
        "reports": _counted(known, REPORT_NAMES),
    }


def plan(source) -> dict:
    known = Known(source, planned=True)
    snap = known.snap
    # in the order of the import: what is left out takes others with it
    for kind, missing in MISSING.items():
        for names, row in known.listed(kind):
            if known.new(kind, *names) and (why := missing(row, known)):
                known.leave(why, kind, *names)
    devices = snap.get("devices", [])
    imported = _stored(source.devices)
    released = _released(source)
    site_names = _site_names(known)
    placed = _placing(known, site_names, imported)
    # the sites left out are listed with the clients, as after the import
    new_sites, sites_here, sites_gone = _split(known, ["site"])
    ret = {
        "clients": {
            **_counted(
                known,
                ["client"],
                sites_gone + _blocks_left_out(known) + _values_left_out(known),
            ),
            **_shown("to_complete", _values_to_fill(known)),
        },
        "sites": _part(new_sites, sites_here, []),
        "custom_fields": _counted(
            known,
            ["custom_field"],
            _fields_left_out(known, *CustomFieldModel.values),
        ),
        "scripts": _counted(
            known,
            ["script"],
            [
                skip
                for (name, shell), s in known.listed("script")
                if known.new("script", name, shell)
                for skip in _env_dropped(s)
            ],
        ),
        "snippets": _counted(known, ["snippet"]),
        "keystore": _counted(known, ["keystore"]),
        "devices": {
            **_part(
                [d["hostname"] for d in devices if d["ref"] not in imported],
                [d["hostname"] for d in devices if d["ref"] in imported],
                [],
                [
                    skip
                    for d in devices
                    if d["ref"] not in imported
                    for skip in _owned(
                        known,
                        f"{d['hostname']}: ",
                        d.get("checks", []),
                        d.get("tasks", []),
                    )
                    + [
                        _skip(f"{d['hostname']}: {name}", build.TOO_LONG)
                        for name in d.get("too_long", [])
                    ]
                ]
                + [_skip(d["hostname"], NO_SITE) for d in devices if placed(d)[1]]
                + [skip for d in devices for skip in _too_late(d, released)],
            ),
            # devices whose site is not in the snapshot cannot be placed
            "without_site": sum(1 for d in devices if d["site_ref"] not in site_names),
            # policy, patch policy, settings, checks or tasks of their own
            "with_device_data": sum(1 for d in devices if _brings_more(d)),
        },
        **_plan_more(source, known),
    }
    for part, names in snap.get("repeated", {}).items():
        row, gone = ret[part], [_skip(n, REPEATED) for n in names]
        row["skipped"] = (gone + row["skipped"])[:SHOWN]
        row["skipped_count"] += len(gone)
    return ret


def _env_dropped(script) -> list[dict]:
    denied = build.denied_env(script["env_vars"])
    return [_skip(f"{script['name']}: {', '.join(denied)}", ENV_DROPPED)] * bool(denied)


def _client_rows(known) -> list[tuple]:
    """(shown name, kind, object here or None, row) of the clients and sites
    that are not left out"""
    clients = Client.objects.in_bulk()
    sites = Site.objects.select_related("client").in_bulk()
    return [
        (_name(kind, names), kind, here.get(known.pk(kind, *names)), row)
        for c in known.snap.get("clients", [])
        for kind, here, names, row in [("client", clients, (c["name"],), c)]
        + [("site", sites, (c["name"], s["name"]), s) for s in c["sites"]]
        if not known.why(kind, *names)
    ]


def _blocks_left_out(known) -> list[dict]:
    """Clients and sites here that do not block policy inheritance while they
    do over there; the import never changes what exists."""
    return [
        _skip(f"{name}: block policy inheritance", BLOCK_LEFT_OUT)
        for name, _, obj, row in _client_rows(known)
        if row["block_policy_inheritance"] and obj and not obj.block_policy_inheritance
    ]


def _values_left_out(known) -> list[dict]:
    """Custom field values of clients and sites over the import's caps."""
    return [
        _skip(f"{name}: {value}", build.TOO_LONG)
        for name, _, _, row in _client_rows(known)
        for value in row.get("too_long", ())
    ]


def _other_type(known) -> dict:
    """{key: reason} of the custom fields here whose type cannot hold the
    values of the source's field."""
    types = dict(CustomField.objects.values_list("pk", "type"))
    ret = {}
    for names, f in known.listed("custom_field"):
        here = types.get(known.pk("custom_field", *names), f["type"])
        if here != f["type"] and here in STRICT_TYPES:
            ret[_key(*names)] = (
                f"a {here} field here, a {f['type']} field over there; its "
                "values are not taken over"
            )
    return ret


def _fields_left_out(known, *models) -> list[dict]:
    other = _other_type(known)
    return [
        _skip(_name("custom_field", names), other[_key(*names)])
        for names, _ in known.listed("custom_field")
        if _key(*names) in other and names[0] in models
    ]


def _taken(model: str, values: dict, other: dict) -> dict:
    return {k: v for k, v in values.items() if _key(model, k) not in other}


def _values_to_fill(known) -> list[str]:
    """Clients and sites already here that lack a custom field value the source
    has; the import fills these too."""
    other = _other_type(known)
    set_here = {
        (kind, getattr(v, f"{kind}_id"), v.field_id)
        for kind, model in (("client", ClientCustomField), ("site", SiteCustomField))
        for v in model.objects.select_related("field")
        if v.value not in link.EMPTY
    }
    return [
        name
        for name, kind, obj, row in _client_rows(known)
        if obj
        and any(
            value not in link.EMPTY
            and known.has("custom_field", kind, field)
            and (kind, obj.pk, known.pk("custom_field", kind, field)) not in set_here
            for field, value in _taken(kind, row["custom_fields"], other).items()
        )
    ]


def _slots_lost(known, slots: tuple) -> list[dict]:
    """The lost slots of clients and sites that are still empty here."""
    return [
        _skip(
            _slot(name, slot),
            TEMPLATE_LOST if slot == "alert_template" else build.POLICY_LOST,
        )
        for name, _, obj, row in _client_rows(known)
        for slot in slots
        if slot in row.get("lost", ()) and getattr(obj, f"{slot}_id", None) is None
    ]


def _slots_planned(known, slots: tuple, defaults: dict, names: set) -> list[dict]:
    """The empty slots of clients, sites and the global settings the import
    would fill with one of names, its new policies or templates."""
    core = CoreSettings.objects.first()
    return [
        _skip(f"default {slot.replace('_', ' ')}", name)
        for slot, name in defaults.items()
        if name.lower() in names and core and getattr(core, f"{slot}_id") is None
    ] + [
        _skip(_slot(name, slot), row[slot])
        for name, _, obj, row in _client_rows(known)
        for slot in slots
        if row[slot].lower() in names and getattr(obj, f"{slot}_id", None) is None
    ]


def _shown(key: str, rows: list) -> dict:
    return {f"{key}_count": len(rows), key: rows[:SHOWN]}


def _import_clients(known, done, skip):
    for row in _blocks_left_out(known) + _values_left_out(known):
        skip(row["name"], row["reason"])
    other = _other_type(known)
    clients, sites = Client.objects.in_bulk(), Site.objects.in_bulk()
    for c in known.each(known.snap.get("clients", [])):
        client = clients.get(known.pk("client", c["name"]))
        if why := known.why("client", c["name"]):
            skip(c["name"], why)
        elif client is None:
            client = Client(
                name=c["name"], block_policy_inheritance=c["block_policy_inheritance"]
            )
            client.save()
            known.add(client, "client", c["name"])
            done["clients"] += 1
        if client:
            values = _taken("client", c["custom_fields"], other)
            link.fill(client, "client", values, known)
        for s in c["sites"]:
            names = c["name"], s["name"]
            if why := known.why("site", *names):
                skip(_name("site", names), why)
                continue
            site = sites.get(known.pk("site", *names))
            if site is None:
                site = Site(
                    client=client,
                    name=s["name"],
                    block_policy_inheritance=s["block_policy_inheritance"],
                )
                site.save()
                known.add(site, "site", *names)
                done["sites"] += 1
            values = _taken("site", s["custom_fields"], other)
            link.fill(site, "site", values, known)


def _import_fields(known, done, skip):
    for row in _fields_left_out(known, *CustomFieldModel.values):
        skip(row["name"], row["reason"])
    for names, f in _fresh(known, "custom_field", skip):
        field = CustomField(**{k: v for k, v in f.items() if k not in IDENT})
        field.save()
        known.add(field, "custom_field", *names)
        done["custom_fields"] += 1


def _import_scripts(known, done, skip):
    for names, s in _fresh(known, "script", skip):
        script = Script(
            name=s["name"],
            description=s["description"],
            shell=s["shell"],
            category=s["category"] or None,
            args=s["args"],
            env_vars=s["env_vars"],
            script_body=s["body"],
            default_timeout=s["timeout"],
            supported_platforms=s["platforms"],
            run_as_user=s["run_as_user"],
            syntax=s["syntax"] or None,
            favorite=s["favorite"],
            hidden=s["hidden"],
        )
        script.save()
        for dropped in _env_dropped(s):
            skip(dropped["name"], dropped["reason"])
        known.add(script, "script", *names)
        done["scripts"] += 1


def _import_snippets(known, done, skip):
    for names, s in _fresh(known, "snippet", skip):
        snippet = ScriptSnippet(
            name=s["name"], desc=s["desc"], code=s["code"], shell=s["shell"]
        )
        snippet.save()
        known.add(snippet, "snippet", *names)
        done["snippets"] += 1


def _import_keystore(known, done, skip):
    for names, k in _fresh(known, "keystore", skip):
        entry = GlobalKVStore(name=k["name"], value=k["value"])
        entry.save()
        known.add(entry, "keystore", *names)
        done["keystore"] += 1


DEVICE_KEYS = link.DEVICE_KEYS


def _device_data(d) -> dict:
    return {k: d[k] for k in DEVICE_KEYS if d.get(k)}


def _released(source) -> dict:
    """{ref: data} of the linked devices nothing is held back for."""
    rows = source.devices.exclude(agent=None).values_list("ref", "data")
    return {ref: data for ref, data in rows if not data.get("held")}


def _too_late(d, released: dict) -> list[dict]:
    """What acts on the device over there only since it was linked here."""
    if d["ref"] not in released:
        return []
    there, had = _device_data(d), released[d["ref"]]
    new = Counter(link.acts(there)) - Counter(link.acts(had))
    return [
        _skip(f"{d['hostname']}: {name}", LINKED_ALREADY) for name in new.elements()
    ]


def _brings_more(d) -> bool:
    """Whether linking changes more than what every new agent has anyway."""
    data = _device_data(d)
    return (
        bool(link.acts(data))
        or any(
            value != Agent._meta.get_field(name).get_default()
            for name, value in data.pop("settings", {}).items()
        )
        or bool(set(data) - {"patch_policy"})
    )


def _stored(rows) -> dict:
    """{ref: (agent, data, site)} of the imported devices"""
    return {ref: row for ref, *row in rows.values_list("ref", "agent", "data", "site")}


def _placing(known, site_names: dict, stored: dict):
    """A function: device of the snapshot -> (pk of its site here, whether the
    source names a site that is not here)"""
    here = {known.pk("site", *names) for names in site_names.values()}

    def placed(d) -> tuple:
        names = site_names.get(d["site_ref"])
        _, before, site_id = stored.get(d["ref"]) or (None, {}, None)
        # a site given to the row here stays until the device moves over there
        if "site_ref" in before:
            moved = before["site_ref"] != d["site_ref"]
        else:
            # a row of an older release: not when its site was renamed here
            moved = site_id in here
        if names and (moved or not site_id):
            site_id = known.pk("site", *names)
        lost = names and not site_id and not known.has("site", *names)
        return site_id, bool(lost)

    return placed


def _import_devices(source, known, done, skip, activate):
    other = _other_type(known)
    # locked until the part is written: an agent that enrolls now waits in
    # link.apply and links to the new state
    stored = _stored(source.devices.select_for_update())
    placed = _placing(known, _site_names(known), stored)
    released = _released(source)
    for d in known.each(known.snap.get("devices", [])):
        agent, before, _ = stored.get(d["ref"]) or (None, {}, None)
        site_id, lost = placed(d)
        if lost:
            skip(d["hostname"], NO_SITE)
        data = {
            "description": d["description"],
            "notes": d["notes"],
            "custom_fields": _taken("agent", d["custom_fields"], other),
            "site_ref": d["site_ref"],
            **_device_data(d),
        }
        # what the link step left out stays listed
        if "link_skipped" in before:
            data["link_skipped"] = before["link_skipped"]
        if d["ref"] in released:
            # its data was applied: what is new is listed, not kept, or it would
            # act unseen should the device ever link again
            for late in _too_late(d, released):
                skip(late["name"], late["reason"])
            data |= {k: before.get(k) for k in link.HELD_KEYS}
            hold = False
        elif agent:
            hold = True
        else:
            # a release holds for what was reviewed, not for what is new
            hold = not activate and (
                before.get("held") is not False
                or any(data.get(k) != before.get(k) for k in link.HELD_KEYS)
            )
        data["held"] = hold and bool(link.acts(data))
        _, created = ImportedDevice.objects.update_or_create(
            source=source,
            ref=d["ref"],
            defaults={
                "site_id": site_id,
                "hostname": d["hostname"],
                "serial": d["serial"],
                "plat": d["plat"],
                "goarch": d["goarch"],
                "monitoring_type": d["monitoring_type"],
                "os_name": d["os_name"],
                "data": data,
            },
        )
        done["devices"] += int(created)


def _client_pks(names, known) -> list[int]:
    return [pk for n in names if (pk := known.pk("client", n))]


def _site_pks(pairs, known) -> list[int]:
    return [pk for c, s in pairs if (pk := known.pk("site", c, s))]


def _import_url_actions(known, done, skip):
    for names, u in _fresh(known, "url_action", skip):
        action, why = build.save(URLActionSerializer(data=u))
        if action is None:
            skip(u["name"], why)
            continue
        known.add(action, "url_action", *names)
        done["url_actions"] += 1


def _slot(name: str, slot: str) -> str:
    return f"{name}: {slot.replace('_', ' ')}"


def _set_to(found) -> str:
    on = found.active if isinstance(found, Policy) else found.is_active
    return SLOT_FILLED.format(found.name, "at once" if on else "once you switch it on")


def _fill_defaults(names: dict, rows: dict, filled) -> None:
    """The same for the empty default slots of the global settings."""
    core = CoreSettings.objects.first()
    found = {
        slot: rows[name.lower()]
        for slot, name in names.items()
        if name.lower() in rows and core and getattr(core, f"{slot}_id") is None
    }
    for slot, obj in found.items():
        setattr(core, slot, obj)
        filled(_skip(f"default {slot.replace('_', ' ')}", _set_to(obj)))
    if found:
        core.save()


def _fill_slots(known, slots: tuple, rows: dict, filled) -> None:
    """Gives clients and sites here the policy or template they had over
    there, where that slot is still empty, and lists each through filled.
    rows holds only what this run created: a name here may be another
    object, and a slot emptied here on purpose stays empty on later runs."""
    for name, _, obj, row in _client_rows(known):
        if obj is None:
            continue
        changed = False
        for slot in slots:
            found = rows.get((row.get(slot) or "").lower())
            if found and getattr(obj, f"{slot}_id") is None:
                setattr(obj, slot, found)
                changed = True
                filled(_skip(_slot(name, slot), _set_to(found)))
        if changed:
            obj.save()


def _import_templates(source, known, done, skip, filled, activate):
    made = {}
    for names, t in _fresh(known, "alert_template", skip):
        data = {**t["fields"], "name": t["name"]}
        # its page asks for a second factor before such a template is saved
        kinds = data.get("action_type"), data.get("resolved_action_type")
        if not activate or "server" in kinds:
            data["is_active"] = False
        for prefix in ("", "resolved_"):
            data[f"{prefix}action"] = known.script(t[f"{prefix}action"])
            data[f"{prefix}action_rest"] = known.pk(
                "url_action", t[f"{prefix}action_rest"]
            )
        data["excluded_clients"] = _client_pks(t["excluded_clients"], known)
        data["excluded_sites"] = _site_pks(t["excluded_sites"], known)
        template, why = build.save(AlertTemplateSerializer(data=data))
        if template is None:
            skip(t["name"], why)
            continue
        known.add(template, "alert_template", *names)
        made[t["name"].lower()] = template
        if "alert_templates" in (source.created or {}):
            _remember(source, "alert_templates", template.pk)
        done["alert_templates"] += 1
        for lost in _lost_actions(t):
            skip(lost["name"], lost["reason"])
    for names, t in known.listed("alert_template"):
        if _exclusion_lost(t, known) and known.pk("alert_template", *names):
            made.pop(t["name"].lower(), None)
            skip(_assignment(t), EXCLUSION_LOST)
    for lost in _slots_lost(known, ("alert_template",)):
        skip(lost["name"], lost["reason"])
    _fill_slots(known, ("alert_template",), made, filled)
    _fill_defaults(_default_template(known.snap), made, filled)


def _import_policies(source, known, done, skip, filled, activate):
    own = Policy.objects.in_bulk(_own(source, "policies"))
    blocked, made = _blocked(known), {}
    for names, p in known.each(known.listed("policy")):
        prefix = f"{p['name']}: "
        if pk := known.pk("policy", *names):
            # never one this source did not create
            policy = own.get(pk)
            if policy and policy.active and not activate:
                if _incomplete(source, policy, p):
                    skip(p["name"], ACTIVE_HERE)
            elif policy:
                completed = _complete(source, policy, p, known, blocked, skip)
                done["completed"]["policies"] += int(completed)
            continue
        if why := _left_out(known, "policy", names, p):
            skip(p["name"], why)
            continue
        template = None
        if "alert_template" in p["lost"]:
            skip(f"{p['name']}: alert template", TEMPLATE_LOST)
        elif p["alert_template"].lower() in blocked:
            skip(_policy_template(p), EXCLUSION_LOST)
        elif p["alert_template"]:
            template = known.pk("alert_template", p["alert_template"])
            if template is None:
                skip(_policy_template(p), "it is not here")
        data = {
            "name": p["name"],
            "desc": p["desc"],
            "active": p["active"] and activate,
            "enforced": p["enforced"],
            "alert_template": template,
            "excluded_clients": _client_pks(p["excluded_clients"], known),
            "excluded_sites": _site_pks(p["excluded_sites"], known),
        }
        policy, why = build.save(PolicySerializer(data=data))
        if policy is None:
            skip(p["name"], why)
            continue
        known.add(policy, "policy", *names)
        made[p["name"].lower()] = policy
        _remember(source, "policies", policy.pk)
        done["policies"] += 1
        owner, taken = {"policy": policy.pk}, []
        checks = build.checks(owner, p["checks"], known, skip, prefix, taken=taken)
        build.tasks(owner, p["tasks"], known, checks, skip, prefix, taken=taken)
        # what a later run must not add again, see _still_missing
        mine = [_child(row) for row in taken] + ([TEMPLATE] if template else [])
        _remember(source, f"policy {policy.pk}", *mine)
        if p["patch_policy"]:
            build.patch_policy(
                p["patch_policy"], skip, f"{prefix}patch policy", policy=policy
            )
    for names, p in known.listed("policy"):
        if _exclusion_lost(p, known) and known.pk("policy", *names):
            made.pop(p["name"].lower(), None)
            skip(_assignment(p), EXCLUSION_LOST)
    for lost in _slots_lost(known, POLICY_SLOTS):
        skip(lost["name"], lost["reason"])
    _fill_slots(known, POLICY_SLOTS, made, filled)
    _fill_defaults(_default_policies(known.snap), made, filled)


def _still_missing(source, policy, p) -> tuple[list, list, dict]:
    checks, tasks, present = build.missing_children(
        policy.policychecks, policy.autotasks, p
    )
    done = _done(source, policy)
    if done is None:
        return [], [], present
    # one created once and deleted or renamed here stays so; twins without
    # an id share a key, so a key is counted
    left = Counter(map(_child, p["checks"] + p["tasks"])) - Counter(done)

    def never_created(row) -> bool:
        left[_child(row)] -= 1
        return left[_child(row)] >= 0

    checks = [c for c in checks if never_created(c)]
    # listed when the policy was created; never one to add later
    tasks = [t for t in tasks if not build.over(t) and never_created(t)]
    return checks, tasks, present


def _incomplete(source, policy, p) -> bool:
    checks, tasks, _ = _still_missing(source, policy, p)
    return bool(
        checks or tasks or (p["alert_template"] and _template_open(source, policy))
    )


def _complete(source, policy, p, known, blocked, skip) -> bool:
    """Adds what a policy this source created was created without: its
    checks, its tasks and its alert template. Returns whether it added any."""
    prefix = f"{p['name']}: "
    checks, tasks, present = _still_missing(source, policy, p)
    owner, taken = {"policy": policy.pk}, []
    new = build.checks(owner, checks, known, skip, prefix, taken=taken)
    build.tasks(owner, tasks, known, {**present, **new}, skip, prefix, taken=taken)
    added = [_child(row) for row in taken]
    if _template_open(source, policy):
        if "alert_template" in p["lost"]:
            skip(f"{p['name']}: alert template", TEMPLATE_LOST)
        elif p["alert_template"].lower() in blocked:
            skip(_policy_template(p), EXCLUSION_LOST)
        elif template := known.pk("alert_template", p["alert_template"]):
            policy.alert_template_id = template
            policy.save()
            added.append(TEMPLATE)
    if added:
        _remember(source, f"policy {policy.pk}", *added)
    return bool(added)


def _import_roles(source, known, done, skip):
    from accounts.serializers import RoleSerializer

    for names, r in _fresh(known, "role", skip):
        data = {
            "name": r["name"],
            **r["perms"],
            "can_view_clients": _client_pks(r["clients"], known),
            "can_view_sites": _site_pks(r["sites"], known),
        }
        role, why = build.save(RoleSerializer(data=data))
        if role is None:
            skip(r["name"], why)
            continue
        known.add(role, "role", *names)
        _remember(source, "roles", role.pk)
        done["roles"] += 1
        for split in _split_perms(r):
            skip(split["name"], split["reason"])


def _import_users(source, known, done, skip):
    own = _own(source, "roles")
    for names, u in _fresh(known, "user", skip):
        lost = _role_lost(u, known, own) if u["role"] else ""
        # passwords and second factors never come along, see USERS_NOTE
        user = User(
            username=u["username"],
            email=u["email"],
            first_name=u["first_name"],
            last_name=u["last_name"],
            role_id=known.pk("role", u["role"]) if u["role"] and not lost else None,
            block_dashboard_login=u["block_dashboard_login"],
            is_active=False,
        )
        user.set_unusable_password()
        try:
            user.full_clean(exclude=["password"])
        except DjangoValidationError as e:
            skip(u["username"], build.reason(e.message_dict))
            continue
        with transaction.atomic():
            user.save()
        if lost:
            skip(f"{u['username']}: role {u['role']}", lost)
        known.add(user, "user", *names)
        done["users"] += 1


def _import_reports(known, done, skip):
    for kind, serializer in (
        ("report_html", ReportHTMLTemplateSerializer),
        ("report_query", ReportDataQuerySerializer),
        ("report_template", ReportTemplateSerializer),
    ):
        for names, row in _fresh(known, kind, skip):
            data = dict(row)
            if kind == "report_template":
                data["template_html"] = known.pk("report_html", row["template_html"])
            obj, why = build.save(serializer(data=data))
            if obj is None:
                skip(_name(kind, names), why)
                continue
            known.add(obj, kind, *names)
            done["reports"] += 1


def _size(known, part: str) -> int:
    # the sites come with their client
    if part in ("clients", "devices"):
        return len(known.snap.get(part, []))
    return sum(len(known.listed(k)) for k, (its, *_) in KINDS.items() if its == part)


def run(
    source, parts, username: str = "importer", activate: bool = False, watch=None
) -> dict:
    """Imports the chosen parts of the snapshot, each part in a transaction
    of its own, and links the devices to agents that are already enrolled.
    activate switches policies, alert templates and the devices' own checks and
    tasks on as they are over there; without it they wait for a review.
    Left out objects come back under "skipped" by part, the client, site
    and default slots it filled under "filled", in the same shape.
    watch is told how far it is and gets the report so far with each part, see
    runs.Watch."""
    snap = source.snapshot or {}
    done = dict.fromkeys((*PARTS, "sites", "linked"), 0)
    # own policies a re-run added checks, tasks or the template to
    done["completed"] = {"policies": 0}
    skipped, filled = defaultdict(list), defaultdict(list)
    steps = (
        # fields first: client, site and device values need them
        ("custom_fields", lambda known, skip: _import_fields(known, done, skip)),
        ("clients", lambda known, skip: _import_clients(known, done, skip)),
        ("scripts", lambda known, skip: _import_scripts(known, done, skip)),
        ("snippets", lambda known, skip: _import_snippets(known, done, skip)),
        ("keystore", lambda known, skip: _import_keystore(known, done, skip)),
        ("url_actions", lambda known, skip: _import_url_actions(known, done, skip)),
        (
            "alert_templates",
            lambda known, skip: _import_templates(
                source, known, done, skip, filled["alert_templates"].append, activate
            ),
        ),
        (
            "policies",
            lambda known, skip: _import_policies(
                source, known, done, skip, filled["policies"].append, activate
            ),
        ),
        ("roles", lambda known, skip: _import_roles(source, known, done, skip)),
        ("users", lambda known, skip: _import_users(source, known, done, skip)),
        ("reports", lambda known, skip: _import_reports(known, done, skip)),
        (
            "devices",
            lambda known, skip: _import_devices(source, known, done, skip, activate),
        ),
    )
    if source.last_import is None and "alert_templates" not in (source.created or {}):
        # a source without this entry imported templates before they were
        # recorded; its devices keep matching them by name, see link.py
        _remember(source, "alert_templates")
    if "custom_fields" not in parts:
        # their own part lists them otherwise
        for part, models in (("clients", ("client", "site")), ("devices", ("agent",))):
            if part in parts and (rows := _fields_left_out(Known(source), *models)):
                skipped[part] += rows
    committed, running = [], None

    def report(finished) -> dict:
        ret = dict(done)
        for key, by in (("skipped", skipped), ("filled", filled)):
            rows = {k: v for k, v in by.items() if v and k in finished}
            ret |= {key: rows, f"{key}_total": {k: len(v) for k, v in rows.items()}}
        return ret

    try:
        for part, step in steps:
            if part not in parts:
                continue
            running = part
            if watch:
                watch.at(part, 0, 0)
            for name in snap.get("repeated", {}).get(part, ()):
                skipped[part].append(_skip(name, REPEATED))
            with transaction.atomic():
                known = Known(source)
                if watch:
                    known.tell = partial(watch.at, part, total=_size(known, part))
                    known.tell(0)
                step(
                    known,
                    lambda name, why, part=part: skipped[part].append(_skip(name, why)),
                )
                known.record(part)
                if watch:
                    watch.finish(part, report([*committed, part]))
            committed.append(part)
        running = None
        if watch:
            watch.check()
        source.last_import = djangotime.now()
        type(source).objects.filter(pk=source.pk).update(last_import=source.last_import)
        if "devices" in parts:
            # after the devices part committed: its own step in the audit
            running = "linking"
            if watch:
                watch.at(running, 0, 0)
            done["linked"] = link.link_source(source)
        running = None
    finally:
        # also after a failure: the parts before it are committed
        chosen = [p for p in PARTS if p in committed]
        if "alert_templates" in chosen or "policies" in chosen:
            # what the saves queued may have run before the part was committed
            cache_agents_alert_template.delay()
        message = f"{username} imported from {source.name}: {', '.join(chosen)}"
        added = {p: done[p] for p in chosen}
        if "clients" in committed:
            added["sites"] = done["sites"]
        AuditLog.objects.create(
            username=username,
            object_type=AuditObjType.BULK,
            action=AuditActionType.ADD,
            message=message[:255],
            after_value={
                "source": source.name,
                "parts": chosen,
                "switched_on": activate,
                "added": added,
                "left_out": {p: len(skipped.get(p, ())) for p in chosen},
                "completed": done["completed"],
                "filled": {p: len(v) for p, v in filled.items() if p in chosen},
                **({"failed": running} if running else {}),
            },
        )
    return report(committed)

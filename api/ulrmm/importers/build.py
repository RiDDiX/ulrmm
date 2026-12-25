# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Rows of the snapshot -> objects here, through the serializers the API
uses, so an import is checked like an edit in the dashboard. A row that does
not pass is left out with the reason; it never stops the others."""

import datetime as dt
from collections import Counter, defaultdict

from django.db import DataError, IntegrityError, transaction
from django.utils import timezone
from django.utils.dateparse import parse_datetime
from rest_framework.exceptions import ValidationError

from checks.serializers import CheckSerializer
from scripts.models import ENV_DENIED, ENV_NAME
from ulrmm.constants import AgentPlat, CheckType, TaskType
from winupdate.models import WinUpdatePolicy
from winupdate.serializers import WinUpdatePolicySerializer

from .known import Names

WINDOWS_ONLY = (CheckType.WINSVC, CheckType.EVENT_LOG)
SERVICE_PLATS = (AgentPlat.LINUX, AgentPlat.FREEBSD)
# a value over the import's caps: the row is left out, never cut
TOO_LONG = "a value is longer than the import takes, take it over by hand"
POLICY_LOST = "its policy over there is not in the source's list, set one here"
# taken over, but off: every device that moves here enrolls as a new one
ONBOARDING = (
    "an onboarding task would run again on every device that moves here; it "
    "arrives disabled, enable it once they are here"
)


def reason(errors) -> str:
    """The first message of a serializer's errors."""
    while isinstance(errors, (dict, list)) and errors:
        if isinstance(errors, dict):
            name, errors = next(iter(errors.items()))
            if name != "non_field_errors" and isinstance(errors, list) and errors:
                return f"{name}: {errors[0]}"[:300]
        else:
            errors = errors[0]
    return str(errors)[:300] or "not valid"


def save(serializer, **extra):
    """(object, "") or (None, reason); a failed row rolls back alone."""
    if not serializer.is_valid():
        return None, reason(serializer.errors)
    try:
        with transaction.atomic():
            return serializer.save(**extra), ""
    except ValidationError as e:
        return None, reason(e.detail)
    except (IntegrityError, DataError):
        return None, "it does not fit into this installation"


def denied_env(env_vars) -> list[str]:
    """The names of env_vars no script gets from here, see check_env_vars."""
    names = [e.partition("=")[0] for e in env_vars or []]
    return [n for n in names if not ENV_NAME.fullmatch(n) or ENV_DENIED.fullmatch(n)]


def env_text(names: list[str]) -> str:
    return f"{', '.join(names)} cannot be set as an environment variable here"


def missing(row, kind: str, available) -> str:
    """Why a check or task cannot be taken, "" when it can. available(ref)
    tells whether a script reference resolves."""
    if kind == "checks":
        if row["fields"]["check_type"] == CheckType.SCRIPT and not available(
            row["script"]
        ):
            return _no_script(row["script"])
        denied = denied_env(row["fields"].get("env_vars"))
        return env_text(denied) if denied else ""
    if row.get("too_long"):
        return TOO_LONG
    for action in row["actions"]:
        if action["type"] != "script":
            continue
        if not available(action["script"]):
            return _no_script(action["script"], action["name"])
        if denied := denied_env(action["env_vars"]):
            return env_text(denied)
    if not row["actions"]:
        return "it has no actions"
    if over(row):
        return "it runs once at a time that has passed, or it has expired"
    return ""


def over(task) -> bool:
    """A run-once task whose time has passed, or an expired one."""
    fields = task["fields"]
    return _past(fields.get("expire_date")) or (
        fields.get("task_type") == TaskType.RUN_ONCE
        and _past(fields.get("run_time_date"))
    )


def is_onboarding(task) -> bool:
    return task["fields"].get("task_type") == TaskType.ONBOARDING


def _past(value) -> bool:
    try:
        when = parse_datetime(value or "")
    except ValueError:
        return False
    if when is None:
        return False
    if timezone.is_naive(when):
        when = timezone.make_aware(when, dt.timezone.utc)
    # the agent's wall clock: a day of margin for its time zone
    return when < timezone.now() - dt.timedelta(days=1)


def _no_script(ref, name: str = "") -> str:
    if not ref:
        # name: what the task calls it, all that is known of a library script
        return f"its script {name} is not in the source's list".replace("  ", " ")
    return f"script {ref['name']} is not here"


def missing_children(checks, tasks, p) -> tuple[list, list, dict]:
    """The checks and tasks of snapshot row p (a policy or device) that the
    owner's checks and tasks here lack, and {check ref: check} of those it
    has; matched by description and name."""
    have = defaultdict(list)
    for c in checks.order_by("pk"):
        # spaced like validate's names: the description here has double spaces
        have[" ".join(c.readable_desc.split())[:255].lower()].append(c)
    # twins (one description, e.g. a script with other arguments) are told
    # apart by the fields the builder writes; a single one by description
    twins = Counter(c["desc"].lower() for c in p["checks"])
    missing, present = [], {}
    for c in p["checks"]:
        local = have.get(c["desc"].lower(), [])
        if twins[c["desc"].lower()] > 1:
            fields = check_fields(c).items()
            same = (h for h in local if all(getattr(h, k) == v for k, v in fields))
            found = next(same, None)
        else:
            found = local[0] if local else None
        if found is None:
            missing.append(c)
            continue
        local.remove(found)
        if c["ref"]:
            present[c["ref"]] = found
    names = {" ".join(t.name.split()).lower() for t in tasks.all()}
    return (
        missing,
        [t for t in p["tasks"] if t["name"].lower() not in names],
        present,
    )


def check_fields(row) -> dict:
    """The model fields checks() writes for a snapshot check, besides the
    owner and the script."""
    data = dict(row["fields"])
    if data["check_type"] == CheckType.EVENT_LOG and data.get("event_id_is_wildcard"):
        data["event_id"] = 0
    return data


def checks(
    owner: dict, rows, refs: Names, skip, prefix: str = "", plat: str = "", taken=None
):
    """Creates the checks of a policy or agent; returns {ref: check}. The rows
    it created are appended to taken, when given."""
    made = {}
    for row in rows:
        name = f"{prefix}{row['desc']}"
        why = missing(row, "checks", lambda r: refs.script(r) is not None)
        kind = row["fields"]["check_type"]
        if not why and plat and kind in WINDOWS_ONLY and plat != AgentPlat.WINDOWS:
            why = f"{kind} checks are only supported on Windows agents"
        if not why and plat and kind == CheckType.SYSTEMD and plat not in SERVICE_PLATS:
            why = "Service checks are only supported on Linux and FreeBSD agents"
        if why:
            skip(name, why)
            continue
        data = {**check_fields(row), **owner, "script": refs.script(row["script"])}
        check, why = save(CheckSerializer(data=data, partial=True))
        if check is None:
            skip(name, why)
            continue
        if taken is not None:
            taken.append(row)
        if row["ref"]:
            made[row["ref"]] = check
    return made


def tasks(
    owner: dict, rows, refs: Names, made_checks: dict, skip, prefix="", taken=None
):
    """Creates the tasks of a policy or agent; returns the new tasks. The rows
    it created are appended to taken, when given."""
    from autotasks.serializers import TaskSerializer

    done = []
    for row in rows:
        name = f"{prefix}{row['name']}"
        why = missing(row, "tasks", lambda r: refs.script(r) is not None)
        check = made_checks.get(row["assigned_check"])
        if not why and row["assigned_check"] and check is None:
            why = "its check was not imported"
        field = refs.pk("custom_field", "agent", row["custom_field"])
        if not why and row["custom_field"] and field is None:
            why = f"custom field {row['custom_field']} is not here"
        if why:
            skip(name, why)
            continue
        actions = [
            (
                {**a, "script": refs.script(a["script"])}
                if a["type"] == "script"
                else {k: v for k, v in a.items() if v is not None or k != "shell"}
            )
            for a in row["actions"]
        ]
        data = {
            **row["fields"],
            **owner,
            "actions": actions,
            "assigned_check": check.pk if check else None,
            "custom_field": field,
        }
        if is_onboarding(row):
            data["enabled"] = False
        task, why = save(TaskSerializer(data=data))
        if task is None:
            skip(name, why)
            continue
        if is_onboarding(row):
            skip(name, ONBOARDING)
        if taken is not None:
            taken.append(row)
        done.append(task)
    return done


def patch_policy(values: dict, skip, name: str, **owner) -> None:
    row = WinUpdatePolicy(**owner)
    if owner.get("agent") is not None:
        # a device that only inherits brings nothing; an edited one here stays
        if is_default(WinUpdatePolicy(**values)):
            return
        row = owner["agent"].winupdatepolicy.order_by("pk").first() or row
        if not is_default(row):
            return
    serializer = WinUpdatePolicySerializer(instance=row, data=values, partial=True)
    _, why = save(serializer, **owner)
    if why:
        skip(name, why)


def is_default(row: WinUpdatePolicy) -> bool:
    # an agent's own patch policy as enrollment creates it: everything inherits
    return all(
        getattr(row, f) == "inherit"
        for f in (
            "critical",
            "important",
            "moderate",
            "low",
            "other",
            "drivers",
            "run_time_frequency",
            "reboot_after_install",
        )
    ) and bool(row.reprocess_failed_inherit)

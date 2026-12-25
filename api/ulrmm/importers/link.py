# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Imported device -> enrolled agent.

A device links to the agent with the same host name (short name, any case)
in its site. When its site has none, an agent of that host name elsewhere is
taken only with the same real serial number. Without a site, a single agent
with that host name anywhere is taken; several are told apart by serial
number. Of several rows with one host name and site, only the one with the
agent's serial number links. A device and an agent with two different real
serial numbers never link (a replacement machine); the row says so. At
enrollment the agent has not reported its serial number yet.
Linking copies the description (if the agent has none), the notes and the
custom field values that are still empty on the agent. From a source that
reads them it also takes the device's own checks and tasks, its policy, its
patch policy and its settings, each only where the agent still has the
default or nothing, and the device's exclusions from policies and alert
templates. What cannot be taken is kept in data["link_skipped"]. While
data["held"] is set, HELD_KEYS wait for release(): they would act on the
device at once, and nobody has reviewed them here yet."""

from collections import Counter, defaultdict

from django.db import transaction

from agents.models import Agent, AgentCustomField, Note
from alerts.tasks import cache_agents_alert_template
from core.models import CustomField
from logs.models import AuditLog
from ulrmm.constants import AuditActionType, AuditObjType, CustomFieldType
from winupdate.models import WinUpdatePolicy

from . import build
from .known import Linked, Names
from .models import ImportedDevice, MigrateState

EMPTY = (None, "", [])
# device-level data the import keeps with the device
DEVICE_KEYS = (
    "policy",
    "patch_policy",
    "settings",
    "checks",
    "tasks",
    "excluded_policies",
    "excluded_templates",
    "lost",
    "too_long",
)
# what of it acts on the device
HELD_KEYS = ("patch_policy", "checks", "tasks")


# a policy of that name made here or by another source may do something else
FOREIGN = (
    "the {} of that name here is not recorded as created by this source; "
    "set it by hand"
)
FOREIGN_POLICY = FOREIGN.format("policy")

# shown on the row: a replacement machine must not inherit the old one's data
OTHER_SERIAL = (
    "Not linked: the agent of this name here has another serial number, "
    "it is another machine."
)


def short(hostname: str) -> str:
    return hostname.split(".")[0].strip().lower()


# what firmware reports when nobody set a serial number
FILLER_SERIALS = {
    "to be filled by o.e.m.",
    "default string",
    "system serial number",
    "chassis serial number",
    "serial number",
    "none",
    "not specified",
    "not applicable",
    "not available",
    "n/a",
    "na",
    "unknown",
    "invalid",
    "oem",
    "empty",
    "0123456789",
    "123456789",
    "1234567890",
    "not defined",
    "not provided",
    "system product name",
    "0000-0000-0000",
}


def real_serial(value) -> str:
    """The serial number in lower case, "" when empty or a filler value."""
    serial = str(value or "").strip().lower()
    if len(serial) < 5 or len(set(serial)) == 1 or serial in FILLER_SERIALS:
        return ""
    return serial


def _in_site(device, agents) -> list:
    name = short(device.hostname)
    return [
        a
        for a in agents
        if device.site_id and a.site_id == device.site_id and short(a.hostname) == name
    ]


def _candidates(device, agents) -> list:
    name = short(device.hostname)
    same = [a for a in agents if short(a.hostname) == name]
    in_site = _in_site(device, agents)
    if len(in_site) == 1:
        return in_site
    if device.site_id and not in_site:
        # an agent of another site or client only when the machine is proven
        serial = real_serial(device.serial)
        return [a for a in same if serial and real_serial(a.serial_number) == serial]
    pool = in_site or same
    if len(pool) > 1 and (serial := real_serial(device.serial)):
        pool = [a for a in pool if real_serial(a.serial_number) == serial]
    return pool


def fill(owner, model: str, values: dict, refs: Names) -> None:
    """Custom field values by field name. A value already set on the owner
    stays; a field the owner has no row for gets one."""
    from clients.models import ClientCustomField, SiteCustomField

    rows = {
        "agent": AgentCustomField,
        "client": ClientCustomField,
        "site": SiteCustomField,
    }[model]
    fields = {f.pk: f for f in CustomField.objects.filter(model=model)}
    for name, value in values.items():
        field = fields.get(refs.pk("custom_field", model, name))
        if field is None:
            continue
        row, created = rows.objects.get_or_create(field=field, **{model: owner})
        if not created and row.value not in EMPTY:
            continue
        if field.type == CustomFieldType.MULTIPLE:
            # an option can hold a comma: never joined and split again
            row.multiple_value = value if isinstance(value, list) else [str(value)]
            row.save()
            continue
        if isinstance(value, list):
            value = ",".join(value)
        row.save_to_field(value)


def _settings(agent, data, skip, own, refs: Names) -> None:
    """own: pks of the policies the device's source created"""
    from agents.views import _AgentEditSerializer

    # the dashboard's edit checks, for what is still at its default here
    values = {
        name: value
        for name, value in (data.get("settings") or {}).items()
        if getattr(agent, name) == Agent._meta.get_field(name).get_default()
        and getattr(agent, name) != value
    }
    if "policy" in (data.get("lost") or []) and agent.policy_id is None:
        skip("policy", build.POLICY_LOST)
    if data.get("policy"):
        found = refs.pks("policy", data["policy"])
        if not found:
            skip(f"policy {data['policy']}", "it is not here")
        elif agent.policy_id is None:
            # never one this source did not create
            if mine := [pk for pk in found if pk in own]:
                values["policy"] = mine[0]
            else:
                skip(f"policy {data['policy']}", FOREIGN_POLICY)
    for name, value in values.items():
        serializer = _AgentEditSerializer(agent, data={name: value}, partial=True)
        _, why = build.save(serializer)
        if why:
            skip(name, why)


def _exclusions(agent, data, skip, own, own_templates, refs: Names) -> None:
    """own, own_templates: pks of what the device's source created; None when
    a release that did not record its templates imported them"""
    from alerts.models import AlertTemplate
    from automation.models import Policy

    for model, kind, names, pks in (
        (Policy, "policy", data.get("excluded_policies"), own),
        (
            AlertTemplate,
            "alert_template",
            data.get("excluded_templates"),
            own_templates,
        ),
    ):
        shown = kind.replace("_", " ")
        for name in names or []:
            found = refs.pks(kind, name)
            if not found:
                skip(f"exclusion from {shown} {name}", "it is not here")
                continue
            if pks is not None:
                # never one this source did not create
                found = [pk for pk in found if pk in pks]
                if not found:
                    skip(f"exclusion from {shown} {name}", FOREIGN.format(shown))
            for obj in model.objects.filter(pk__in=found):
                obj.excluded_agents.add(agent)


def _run_level(agent, data, skip, refs: Names) -> None:
    """HELD_KEYS"""
    from autotasks.tasks import create_win_task_schedule

    if data.get("patch_policy"):
        build.patch_policy(data["patch_policy"], skip, "patch policy", agent=agent)
    owner = {"agent": agent.pk}
    # what the agent has already stays single
    checks, tasks, present = build.missing_children(
        agent.agentchecks,
        agent.autotasks,
        {"checks": data.get("checks") or [], "tasks": data.get("tasks") or []},
    )
    made = build.checks(owner, checks, refs, skip, plat=agent.plat)
    for task in build.tasks(owner, tasks, refs, {**present, **made}, skip):
        transaction.on_commit(lambda pk=task.pk: create_win_task_schedule.delay(pk=pk))


def _skips(skipped: list):
    return lambda name, why: skipped.append({"name": name, "reason": why})


def acts(data) -> list[str]:
    """What of a device's data acts on it (HELD_KEYS), by name."""
    patches = data.get("patch_policy")
    return (
        ["patch policy"]
        * (bool(patches) and not build.is_default(WinUpdatePolicy(**patches)))
        + [f"check {c['desc']}" for c in data.get("checks") or []]
        + [f"task {t['name']}" for t in data.get("tasks") or []]
    )


def held(device) -> list[str]:
    """What the import holds back for a review, by name."""
    data = device.data or {}
    waits = data.get("held", device.agent_id is None)
    return acts(data) if waits else []


def _current(device):
    """The row as it is now, locked: an agent can enroll while a request
    still works on the rows it read."""
    rows = ImportedDevice.objects.select_for_update(of=("self",))
    # the agent stays out: the join would still show the state before the wait
    rows = rows.select_related("source").defer("source__snapshot")
    return rows.get(pk=device.pk)


def release(device) -> None:
    """Hands a device what the import held back; one that is not linked yet
    gets it when it links."""
    with transaction.atomic():
        device = _current(device)
        # False, not gone: a later import of the same data keeps the release
        data = {**device.data, "held": False}
        if device.agent_id and held(device):
            skipped = [*data.get("link_skipped", [])]
            refs = Linked(device.source, data.get("were", ()))
            _run_level(device.agent, data, _skips(skipped), refs)
            data["link_skipped"] = skipped
        device.data = data
        device.save(update_fields=["data"])


def apply(device, agent) -> bool:
    """Links the device to the agent and hands over its data; False when
    another request linked one of the two first."""
    with transaction.atomic():
        device = _current(device)
        # one row per agent, also when another source links at the same time
        Agent.objects.select_for_update().only("pk").get(pk=agent.pk)
        if device.agent_id or ImportedDevice.objects.filter(agent=agent).exists():
            return False
        # a row of a release that held nothing back waits like the others
        data = {"held": True, **(device.data or {})}
        if data.get("description") and not agent.description:
            Agent.objects.filter(pk=agent.pk).update(description=data["description"])
        # a source deleted and added again brings the same notes once more
        notes = set(Note.objects.filter(agent=agent).values_list("note", flat=True))
        for text in data.get("notes", []):
            if text not in notes:
                Note.objects.create(agent=agent, note=text)
        refs = Linked(device.source, data.get("were", ()))
        fill(agent, "agent", data.get("custom_fields") or {}, refs)
        skipped = []
        skip = _skips(skipped)
        there = device.monitoring_type
        if there and agent.monitoring_type and there != agent.monitoring_type:
            skip(
                "monitoring type",
                f"{there} over there, {agent.monitoring_type} here; it decides "
                "which policy the device gets, change it here if it is wrong",
            )
        if any(data.get(k) for k in DEVICE_KEYS):
            created = device.source.created or {}
            own = created.get("policies", [])
            for name in data.get("too_long") or []:
                skip(name, build.TOO_LONG)
            # a fresh row: the matched one carries only a few fields
            fresh = Agent.objects.get(pk=agent.pk)
            _settings(fresh, data, skip, own, refs)
            _exclusions(fresh, data, skip, own, created.get("alert_templates"), refs)
            if not data.get("held"):
                _run_level(fresh, data, skip, refs)
            device.data = {**data, "link_skipped": skipped}
        elif skipped:
            device.data = {**data, "link_skipped": skipped}
        device.agent = agent
        device.migrate_state = MigrateState.LINKED
        device.migrate_error = ""
        device.save(update_fields=["agent", "migrate_state", "migrate_error", "data"])
        AuditLog.objects.create(
            username="importer",
            agent=agent.hostname,
            agent_id=agent.agent_id,
            object_type=AuditObjType.AGENT,
            action=AuditActionType.MODIFY,
            message=f"importer linked {agent.hostname} to its entry of "
            f"{device.source.name}",
            after_value={
                "source": device.source.name,
                "policy": data.get("policy") or "",
                "acts": [] if data.get("held") else acts(data)[:200],
                "waiting": held(device)[:200],
                "left_out": len(skipped),
            },
        )
    return True


def _short_named(rows, names) -> list[int]:
    # pk and host name only: the large fields load for the matches alone,
    # and short() decides, as the database cannot fold every letter alike
    return [pk for pk, h in rows.values_list("pk", "hostname") if short(h) in names]


def _agents(hostnames):
    # filtered in Python: host names may carry a domain on either side
    wanted = {short(h) for h in hostnames}
    linked = ImportedDevice.objects.exclude(agent=None).values_list("agent_id")
    pks = _short_named(Agent.objects.exclude(pk__in=linked), wanted)
    return list(
        Agent.objects.filter(pk__in=pks).only(
            "pk",
            "hostname",
            "agent_id",
            "site_id",
            "description",
            "wmi_detail",
            "plat",
            "monitoring_type",
        )
    )


def _group(device) -> tuple:
    return short(device.hostname), device.site_id


def link_source(source) -> int:
    # set again below while the serial numbers still differ
    source.devices.filter(agent=None, migrate_error=OTHER_SERIAL).update(
        migrate_error=""
    )
    devices = list(source.devices.filter(agent=None))
    by_name = defaultdict(list)
    for a in _agents(d.hostname for d in devices):
        by_name[short(a.hostname)].append(a)
    current = {d["ref"] for d in (source.snapshot or {}).get("devices", [])}
    groups = defaultdict(list)
    for device in devices:
        groups[_group(device)].append(device)
    serials, stale = {}, set()
    for key, twins in groups.items():
        # a row gone from the source's last read gives way to the live one
        live = [d for d in twins if d.ref in current] or twins
        stale |= {d.pk for d in twins} - {d.pk for d in live}
        groups[key] = live
        serials[key] = Counter(real_serial(d.serial) for d in live)
    taken, count = set(), 0

    def agents(device) -> list:
        return by_name.get(short(device.hostname), [])

    # unique matches in the site first: a fallback never takes their agent
    devices.sort(key=lambda d: len(_in_site(d, agents(d))) != 1)
    for device in devices:
        found = [a for a in _candidates(device, agents(device)) if a.pk not in taken]
        if len(found) != 1 or device.pk in stale:
            continue
        serial = real_serial(found[0].serial_number)
        if serial and real_serial(device.serial) not in ("", serial):
            device.migrate_error = OTHER_SERIAL
            device.save(update_fields=["migrate_error"])
            continue
        # rows of one name and site (a stale and a live row of one machine):
        # only the one row with the agent's serial, never a guess
        if len(groups[_group(device)]) > 1 and not (
            serial
            and real_serial(device.serial) == serial
            and serials[_group(device)][serial] == 1
        ):
            continue
        taken.add(found[0].pk)
        count += apply(device, found[0])
    if count:
        # policies and exclusions of the linked devices decide their template
        cache_agents_alert_template.delay()
    return count


def on_enroll(agent) -> None:
    """Called by newagent. Only a device of the agent's own site links here;
    the others wait for a manual link run, so an install in the wrong site
    never takes over another site's data."""
    name = short(agent.hostname)
    rows = ImportedDevice.objects.filter(agent=None, site_id=agent.site_id)
    found = ImportedDevice.objects.filter(pk__in=_short_named(rows, {name}))
    devices = list(found.select_related("source").defer("source__snapshot"))
    if len(devices) == 1:
        apply(devices[0], agent)

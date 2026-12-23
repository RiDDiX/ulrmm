# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Facts of one client's devices for the evidence report.

Missing, outdated or unreadable facts are unknown, never ok. Only selected
facts leave this module: no keys, passwords, account names or stored errors.
"""

import datetime as dt
from types import SimpleNamespace
from typing import Any, Optional
from zoneinfo import ZoneInfo

from django.db.models import Case, Count, F, Max, Q, TextField, When
from django.db.models.functions import Cast
from django.utils import timezone as djangotime

from ulrmm.constants import ALL_TIMEZONES, AgentPlat
from ulrmm.permissions import _has_perm, _is_restricted
from ulrmm.utils import get_default_timezone

from . import conf
from .utils import DatabaseRow, scoped_queryset

# section -> role permission of the view that shows the same facts
SECTIONS = {
    "patches": "",
    "encryption": "can_view_recovery_keys",
    "protection": "",
    "laps": "can_view_credentials",
    "backups": "can_view_images",
}

OK, PROBLEM, UNKNOWN = "ok", "problem", "unknown"
NOT_USED, NOT_PERMITTED = "not_used", "not_permitted"

PROBLEMS = frozenset("""
    open_updates failed_updates restart_pending
    not_encrypted protection_suspended
    protection
    never_rotated rotation_overdue rotation_failed not_escrowed account_changed
    no_verified_backup backup_old last_run_failed unusual_size volumes_missing
    boot_failed
    """.split())
UNKNOWNS = frozenset("""
    never_reported no_data outdated
    managed_elsewhere not_rated
    read_failed not_confirmed root_not_confirmed not_supported
    not_assessed
    boot_test_due
    """.split())
NOT_SET_UP = "not_set_up"
CODES = PROBLEMS | UNKNOWNS | {NOT_SET_UP}

LIMITS = {
    "stale_days": 14,
    "signature_days": 7,
    "laps_grace_days": 7,
    "backup_days": 7,
    "boot_test_days": 35,
}
MAX_LIMIT = 3650
MAX_NAMES = 10

# a severity is one of these, or the update is not rated
SEVERITIES = r"^(critical|important|moderate|low)$"
# these package managers never tell whether an update closes a security hole
UNRATED = r"^(pacman|apk|flatpak|snap|brew|brew-cask|pkg):"
# these do, but only for repositories that publish advisories
RATED_BY_ADVISORY = r"^(dnf|yum):"


def _options(options: dict) -> tuple[dict, ZoneInfo]:
    limits = dict(LIMITS)
    zone = ""
    for key, value in options.items():
        if key == "timezone":
            zone = value or ""
            if zone and zone not in ALL_TIMEZONES:
                raise ValueError(f"timezone: {zone} is not a known time zone")
        elif key not in LIMITS:
            raise ValueError(f"client_evidence has no option {key}")
        elif type(value) is not int or not 1 <= value <= MAX_LIMIT:
            raise ValueError(f"{key} must be a whole number from 1 to {MAX_LIMIT}")
        else:
            limits[key] = value
    return limits, ZoneInfo(zone) if zone else get_default_timezone()


def _names(values: Any) -> str:
    values = values if isinstance(values, list) else []
    more = len(values) - MAX_NAMES
    text = ", ".join(str(v)[:64] for v in values[:MAX_NAMES])
    return f"{text} and {more} more" if more > 0 else text


class _Report:
    def __init__(self, options: dict, client: Any, user: Any) -> None:
        self.limits, self.zone = _options(options)
        self.client = client
        self.now = djangotime.now()
        self.stale = self.ago("stale_days")
        self.permitted = {
            key: not flag or bool(_has_perm(SimpleNamespace(user=user), flag))
            for key, flag in SECTIONS.items()
        }

    def ago(self, limit: str) -> dt.datetime:
        return self.now - dt.timedelta(days=self.limits[limit])

    def text(self, at: Optional[dt.datetime]) -> str:
        return at.astimezone(self.zone).strftime("%Y-%m-%d %H:%M") if at else ""

    def row(self, codes: list, at=None, detail: str = "", **columns) -> DatabaseRow:
        found = set(codes)
        if found & PROBLEMS:
            status = PROBLEM
        elif found & UNKNOWNS:
            status = UNKNOWN
        else:
            status = NOT_USED if found else OK
        return DatabaseRow(
            status=status, codes=codes, at=self.text(at), detail=detail, **columns
        )

    # facts, one query each

    def load(self, pks: list) -> None:
        self.updates = self._updates(pks)
        if self.permitted["encryption"]:
            self.keys = self._keys(pks)
        if self.permitted["laps"]:
            from laps.models import LapsPolicy

            self.policies = {p.site_id: p for p in LapsPolicy.objects.all()}
        if self.permitted["backups"]:
            self._backups(pks)

    def _updates(self, pks: list) -> dict:
        from winupdate.models import WinUpdate
        from winupdate.posix import UNRATED_SEVERITY

        rows = (
            WinUpdate.objects.filter(agent__in=pks, installed=False, is_driver=False)
            .annotate(category_text=Cast("categories", TextField()))
            .order_by()
            .values("agent_id")
        )
        wanted = ~Q(action="ignore")
        critical = Q(severity__iexact="critical")
        important = Q(severity__iexact="important")
        # the security rule of patches.mirror for an update without a severity
        unrated_security = Q(category_text__icontains="security") & (
            Q(severity=None) | ~Q(severity__iregex=SEVERITIES)
        )
        # posix_packages.sh reports Low for a security advisory without a severity
        unrated_security |= (
            Q(categories__contains=[UNRATED_SEVERITY]) & ~critical & ~important
        )
        not_rated = Q(guid__regex=UNRATED) | Q(
            guid__regex=RATED_BY_ADVISORY, categories=[], kb_article_ids=[]
        )
        return {
            row["agent_id"]: row
            for row in rows.annotate(
                critical=Count("pk", filter=wanted & critical),
                important=Count("pk", filter=wanted & important),
                security=Count("pk", filter=wanted & unrated_security),
                not_rated=Count("pk", filter=wanted & not_rated),
                total=Count("pk", filter=wanted),
                failed=Count("pk", filter=wanted & Q(result="failed")),
                ignored=Count("pk", filter=~wanted),
            )
        }

    def _keys(self, pks: list) -> set:
        from encryption.models import KeyStatus, RecoveryKey

        return set(
            RecoveryKey.objects.filter(
                agent__in=pks, status=KeyStatus.ACTIVE
            ).values_list("agent_id", "kind", "volume")
        )

    def _backups(self, pks: list) -> None:
        from imaging.models import Image, ImageStatus, RestoreTest

        # a point taken while the device belonged to another client stays out
        own = Q(client=self.client) | Q(client=None)
        points = Image.objects.filter(
            own, agent__in=pks, status=ImageStatus.VERIFIED, delete_after=None
        )
        self.points = dict(
            points.order_by()
            .values("agent_id")
            .annotate(n=Count("pk"))
            .values_list("agent_id", "n")
        )
        # imaging.retention.when as SQL
        taken = Case(
            When(snapshot_at__lte=self.now, then=F("snapshot_at")),
            default=F("created_at"),
        )
        self.newest = {
            row["agent_id"]: row
            for row in points.annotate(taken=taken)
            .order_by("agent_id", "-taken", "-created_at")
            .distinct("agent_id")
            .values(
                "agent_id",
                "taken",
                "verified_at",
                "locked_until",
                "suspicious_at",
                "acknowledged_at",
                "native__missing",
            )
        }
        passed = Q(result=RestoreTest.Result.PASSED)
        failed = Q(result=RestoreTest.Result.FAILED)
        self.boots = {
            row["agent_id"]: row
            for row in RestoreTest.objects.filter(own, agent__in=pks)
            .order_by()
            .values("agent_id")
            .annotate(
                passed=Max("finished_at", filter=passed),
                failed=Max("finished_at", filter=failed),
                other=Max("finished_at", filter=~passed & ~failed),
            )
        }

    # one section of one device

    def device(self, agent: dict, key: str) -> DatabaseRow:
        if not self.permitted[key]:
            return DatabaseRow(status=NOT_PERMITTED, codes=[], at="", detail="")
        if agent["last_seen"] is None:
            return self.row(["never_reported"])
        if agent["last_seen"] < self.stale:
            return self.row(["outdated"], agent["last_seen"])
        return getattr(self, key)(agent)

    def age(self, at: Optional[dt.datetime]) -> list:
        """The code of a missing or outdated fact, or nothing."""
        if at is None:
            return ["no_data"]
        return ["outdated"] if at < self.stale else []

    def patches(self, agent: dict) -> DatabaseRow:
        from winupdate.posix import MANAGED_BY

        appliance = agent["wmi_detail__appliance"]
        name = appliance.get("name") if isinstance(appliance, dict) else None
        if agent["plat"] != AgentPlat.WINDOWS and name in list(MANAGED_BY):
            return self.row(["managed_elsewhere"], detail=MANAGED_BY[name])

        at = agent["patch_host_state__scanned_at"]
        if codes := self.age(at):
            return self.row(codes, at)

        n = self.updates.get(agent["pk"]) or dict.fromkeys(
            "critical important security not_rated total failed ignored".split(), 0
        )
        urgent = n["critical"] + n["important"] + n["security"]
        if urgent:
            codes.append("open_updates")
        if n["failed"]:
            codes.append("failed_updates")
        if agent["needs_reboot"]:
            codes.append("restart_pending")
        if n["not_rated"]:
            codes.append("not_rated")
        return self.row(
            codes,
            at,
            critical=n["critical"],
            important=n["important"],
            security=n["security"],
            other=n["total"] - urgent,
            failed=n["failed"],
            ignored=n["ignored"],
        )

    def encryption(self, agent: dict) -> DatabaseRow:
        plat = agent["plat"]
        if plat not in (AgentPlat.WINDOWS, AgentPlat.DARWIN, AgentPlat.LINUX):
            return self.row(["not_supported"])

        at = agent["encryption_state__collected_at"]
        volumes = agent["encryption_state__volumes"] or []
        codes = self.age(at)
        if codes and plat == AgentPlat.DARWIN:
            # every health report of a Mac carries the FileVault state
            health_at = self.health_time(agent)
            health = agent["wmi_detail__health"]
            info = health.get("platform") if isinstance(health, dict) else None
            on = info.get("filevault") if isinstance(info, dict) else None
            if isinstance(on, bool) and not self.age(health_at):
                state = {"protection": "on" if on else "off", "kind": "filevault"}
                volumes = [{"volume": "/", "percent": 100 if on else 0, **state}]
                codes, at = [], health_at
        if codes:
            if at is None and agent["encryption_state__error"]:
                codes = ["read_failed"]
            return self.row(codes, at)

        names: list = []
        if plat == AgentPlat.LINUX:
            if not volumes:
                codes = ["not_encrypted"]
            elif not any(v.get("mount") == "/" for v in volumes):
                codes = ["root_not_confirmed"]
                names = [v["volume"] for v in volumes]
        else:
            found = [(self.volume_code(v), v["volume"]) for v in volumes]
            codes = sorted({code for code, _ in found if code})
            names = [name for code, name in found if code]
            if not volumes:
                codes = ["not_confirmed"]
        protected = [v for v in volumes if v["protection"] == "on"]
        stored = plat != AgentPlat.LINUX and protected
        return self.row(
            codes,
            at,
            _names(names),
            key_stored=(
                all((agent["pk"], v["kind"], v["volume"]) in self.keys for v in stored)
                if stored
                else None
            ),
        )

    @staticmethod
    def volume_code(volume: dict) -> str:
        full = volume["percent"] == 100
        if volume["protection"] == "off":
            # encrypted, but the key lies open on the disk
            return "protection_suspended" if full else "not_encrypted"
        return "" if volume["protection"] == "on" and full else "not_confirmed"

    def health_time(self, agent: dict) -> Optional[dt.datetime]:
        health = agent["wmi_detail__health"]
        ts = health.get("ts") if isinstance(health, dict) else None
        # the device's own clock, so a time ahead of the server is no evidence
        if type(ts) is not int or not 0 < ts <= self.now.timestamp() + 86400:
            return None
        return dt.datetime.fromtimestamp(ts, dt.timezone.utc)

    def protection(self, agent: dict) -> DatabaseRow:
        from checks.health import REPORT_ONLY, security_facts

        at = self.health_time(agent)
        if codes := self.age(at):
            return self.row(codes, at)
        problems, unread, notes = security_facts(
            agent["plat"], agent["wmi_detail__health"], self.limits["signature_days"]
        )
        if agent["plat"] in REPORT_ONLY:
            return self.row(["not_assessed"], at, "; ".join(notes or unread))
        codes = ["protection"] if problems else []
        if unread:
            codes.append("not_confirmed")
        return self.row(codes, at, "; ".join(problems + unread or notes))

    def laps(self, agent: dict) -> DatabaseRow:
        from laps.models import SCRIPTS

        policy = self.policies.get(agent["site_id"]) or self.policies.get(None)
        if not (policy and policy.enabled):
            return self.row([NOT_SET_UP])
        if agent["plat"] not in SCRIPTS:
            return self.row(["not_supported"])

        at = agent["laps_state__last_rotation"]
        codes = []
        if at is None:
            codes.append("never_rotated")
        else:
            due = policy.rotate_days + self.limits["laps_grace_days"]
            if at < self.now - dt.timedelta(days=due):
                codes.append("rotation_overdue")
            if agent["laps_state__account"] != policy.account:
                codes.append("account_changed")
            if agent["laps_state__credential"] is None:
                codes.append("not_escrowed")
        if agent["laps_state__last_error"]:
            codes.append("rotation_failed")
        return self.row(codes, at, days=(self.now - at).days if at else None)

    def backups(self, agent: dict) -> DatabaseRow:
        point = self.newest.get(agent["pk"])
        if point is None:
            kind = agent["profile__effective__schedule__kind"] or "none"
            return self.row([NOT_SET_UP if kind == "none" else "no_verified_backup"])

        codes = []
        if point["taken"] < self.ago("backup_days"):
            codes.append("backup_old")
        if agent["backup_state__consecutive_failures"]:
            codes.append("last_run_failed")
        if point["suspicious_at"] and not point["acknowledged_at"]:
            codes.append("unusual_size")
        if point["native__missing"]:
            codes.append("volumes_missing")
        boot, boot_at = self.boot_test(agent, codes)
        return self.row(
            codes,
            point["taken"],
            _names(point["native__missing"]),
            points=self.points[agent["pk"]],
            verified_at=self.text(point["verified_at"]),
            locked_until=self.text(point["locked_until"]),
            boot=boot,
            boot_at=self.text(boot_at),
        )

    def boot_test(self, agent: dict, codes: list) -> tuple:
        if not agent["profile__effective__restore_test_days"]:
            return "not_scheduled", None
        tests = self.boots.get(agent["pk"], {})
        passed, failed = tests.get("passed"), tests.get("failed")
        if failed and (passed is None or failed > passed):
            codes.append("boot_failed")
            return "failed", failed
        if passed is None or passed < self.ago("boot_test_days"):
            codes.append("boot_test_due")
        if passed:
            return "passed", passed
        return "no_result" if tests else "never", tests.get("other")


def client_evidence(options: dict, client: Any, user: Any) -> DatabaseRow:
    from agents.models import Agent
    from clients.models import Client, Site

    if user is None:
        raise ValueError(
            "This schedule has no owner. Save it again to run it with your permissions."
        )
    if not isinstance(client, Client):
        raise ValueError("Select a client for this report.")
    report = _Report(options, client, user)

    rows = conf.max_rows()
    agents = list(
        scoped_queryset(Agent, user)
        .filter(site__client=client)
        .order_by("site__name", "hostname", "pk")
        .values(
            "pk",
            "hostname",
            "display_name",
            "plat",
            "operating_system",
            "last_seen",
            "needs_reboot",
            "site_id",
            "site__name",
            "wmi_detail__health",
            "wmi_detail__appliance",
            "patch_host_state__scanned_at",
            "encryption_state__volumes",
            "encryption_state__collected_at",
            "encryption_state__error",
            "laps_state__account",
            "laps_state__last_rotation",
            "laps_state__last_error",
            "laps_state__credential",
            "backup_state__consecutive_failures",
            "profile__effective__schedule__kind",
            "profile__effective__restore_test_days",
        )[: rows + 1]
    )
    if len(agents) > rows:
        raise ValueError(f"This client has more than {rows} devices")
    report.load([agent["pk"] for agent in agents])

    sections = [
        DatabaseRow(
            key=key,
            permitted=report.permitted[key],
            counts=(
                dict.fromkeys((OK, PROBLEM, UNKNOWN, NOT_USED), 0)
                if report.permitted[key]
                else {}
            ),
            exceptions=[],
        )
        for key in SECTIONS
    ]
    devices = []
    for agent in agents:
        device = DatabaseRow(
            name=agent["display_name"] or agent["hostname"],
            hostname=agent["hostname"],
            site=agent["site__name"],
            plat=agent["plat"],
            os=agent["operating_system"] or "",
            last_seen=report.text(agent["last_seen"]),
        )
        devices.append(device)
        for section in sections:
            facts = device[section["key"]] = report.device(agent, section["key"])
            if not section["permitted"]:
                continue
            section["counts"][facts["status"]] += 1
            if facts["status"] in (PROBLEM, UNKNOWN):
                section["exceptions"].append(
                    DatabaseRow(
                        name=device["name"],
                        site=device["site"],
                        plat=device["plat"],
                        **facts,
                    )
                )

    for section in sections:
        section["exceptions"].sort(key=lambda row: row["status"] != PROBLEM)

    sites = scoped_queryset(Site, user).filter(client=client).order_by("name")
    return DatabaseRow(
        client=client.name,
        generated_at=report.text(report.now),
        timezone=report.zone.key,
        sites=[DatabaseRow(name=name) for name in sites.values_list("name", flat=True)],
        limited=_is_restricted(user)
        and not user.role.can_view_clients.filter(pk=client.pk).exists(),
        total=len(agents),
        never_reported=sum(agent["last_seen"] is None for agent in agents),
        limits=DatabaseRow(report.limits),
        sections=sections,
        devices=devices,
    )

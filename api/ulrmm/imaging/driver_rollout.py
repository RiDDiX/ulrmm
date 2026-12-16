# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Frozen wave membership, one outstanding activation per host, and a fail-closed breaker."""

from datetime import timedelta

from django.db import transaction
from django.utils import timezone
from django.db.models import F, Q

from . import signing_jobs, signing_pki as pki
from .models import (
    DriverAssignment,
    DriverHost,
    DriverRollout,
    SigningArtifact,
    SigningProvider,
)
from .service import audit
from .signing_pki import check

WAVES = ("canary", "group", "fleet")
BAD = ("failed", "blocked", "rollback", "timeout")


def alert(agent, message):
    from alerts.models import Alert
    from notify.dispatch import dispatch

    row = Alert.objects.create(
        agent=agent, alert_type="backup", severity="error", message=message
    )
    transaction.on_commit(
        lambda: dispatch(
            dict(
                source="backup",
                severity="error",
                title=message,
                body=message,
                agent=agent,
                alert=row,
                dedupe_key=f"alert:{row.pk}:error",
                dedupe_hours=0,
            )
        ),
        robust=True,
    )


def pause(roll, agent, reason):
    if not roll.paused:
        roll.paused = True
        roll.reason = reason
        roll.save(update_fields=["paused", "reason"])
        msg = f"Driver rollout {roll.id} paused in {roll.wave}. {reason}"
        audit(agent, "signing", msg)
        alert(agent, msg)


def eligible(artifact):
    check(not artifact.test and artifact.status == "signed")
    doc = pki.verify_manifest(artifact)
    check(doc["size"] <= 128 << 20)
    if doc["method"] == "pkcs7":
        check(
            artifact.provider_id == artifact.authority_id,
            "Use the provisioned publisher for MOK.",
        )
        return "linux"
    check(
        doc["method"] == "microsoft"
        or (doc["method"] == "manifest" and artifact.name.lower().endswith(".zip")),
        "Select a signed Windows package or Linux module.",
    )
    return "windows"


@transaction.atomic
def schedule(artifact, members, soak, threshold, watchdog, opt_in, actor):
    os_name = eligible(artifact)
    check(isinstance(members, dict) and members.get("canary"), "Select pilot hosts.")
    hosts = {}
    groups = {}
    for wave in WAVES:
        ids = members.get(wave, [])
        check(
            isinstance(ids, list)
            and len(ids) <= 10000
            and all(isinstance(s, str) for s in ids)
        )
        rows = list(
            DriverHost.objects.filter(
                agent__agent_id__in=ids,
                agent__plat=os_name,
                authority=artifact.authority,
            ).select_related("agent")
        )
        check(
            len(rows) == len(ids) and all(r.pk not in hosts for r in rows),
            "Use disjoint waves of hosts enrolled in this trust policy and platform.",
        )
        hosts.update({r.pk: r for r in rows})
        groups[wave] = rows
    if os_name == "windows" and artifact.provider.kind != pki.MS:
        check(opt_in, "Private Windows drivers require explicit test policy opt-in.")
    roll = DriverRollout.objects.create(
        artifact=artifact,
        soak_seconds=soak,
        error_percent=threshold,
        watchdog_seconds=watchdog,
        allow_unsigned_or_test_signed_kernel_driver=opt_in,
    )
    DriverAssignment.objects.bulk_create(
        [
            DriverAssignment(host=h, rollout=roll, wave=w)
            for w in WAVES
            for h in groups[w]
        ]
    )
    audit(
        None,
        actor,
        f"Driver rollout {roll.id} created for {artifact.pk}. Hosts {len(hosts)}, soak {soak}s, threshold {threshold}%, watchdog {watchdog}s, private kernel policy {opt_in}.",
    )
    for w in WAVES:
        for host in groups[w]:
            audit(host.agent, actor, f"Assigned to {roll.id} wave {w}.")
    return roll


def evaluate(roll, now):
    if roll.paused or roll.wave == "done":
        return
    assignments = roll.driverassignment_set
    current = assignments.filter(wave=roll.wave)
    first = current.first()
    if not first:
        pause(roll, None, "Wave membership lost.")
        return
    try:
        eligible(roll.artifact)
    except Exception:
        pause(roll, first.host.agent, "Publisher or artifact no longer valid.")
        return
    bad = current.filter(status__in=BAD).count()
    done = current.filter(status="healthy").count() + bad
    if bad and (roll.wave == "canary" or 100 * bad > roll.error_percent * done):
        pause(roll, first.host.agent, f"Failure threshold exceeded ({bad}/{done}).")
        return
    if (
        done != current.count()
        or current.filter(
            updated_at__gt=now - timedelta(seconds=roll.soak_seconds)
        ).exists()
    ):
        return
    roll.wave = next(
        (
            w
            for w in WAVES[WAVES.index(roll.wave) + 1 :]
            if assignments.filter(wave=w).exists()
        ),
        "done",
    )
    roll.save(update_fields=["wave"])
    audit(None, "signing", f"Driver rollout {roll.pk} advanced to {roll.wave}.")


def result(host, pk, status, detail):
    check(
        status in ("healthy", "blocked", "failed", "rollback")
        and isinstance(detail, str)
        and len(detail) <= 256
    )
    item = DriverAssignment.objects.filter(pk=pk, host=host).first()
    check(item, "Unknown activation.")
    roll = DriverRollout.objects.select_for_update().get(pk=item.rollout_id)
    item.refresh_from_db()
    if item.status == status or (
        item.status == "timeout" and status in ("blocked", "failed")
    ):
        return
    check(
        item.status == "activating"
        or (status == "rollback" and item.status in ("healthy", "timeout"))
    )
    if status == "healthy":
        check(
            not roll.paused
            and item.updated_at + timedelta(seconds=roll.watchdog_seconds)
            > timezone.now(),
            "Activation approval expired.",
        )
        eligible(roll.artifact)
        check(host.authority_id == roll.artifact.authority_id)
    item.status = status
    item.detail = detail
    item.save()
    audit(
        host.agent, "agent", f"Driver {item.pk} in rollout {roll.id} {status}. {detail}"
    )
    if status == "rollback":
        alert(
            host.agent,
            f"Critical driver rollback on {host.agent.hostname} for {roll.id}.",
        )
        if item.wave != roll.wave:
            pause(roll, host.agent, "Late watchdog rollback.")
    evaluate(roll, timezone.now())


def claim(host):
    if not host.authority_id:
        return {"trust": None}
    authority = host.authority
    if authority.revoked or authority.expires_at <= timezone.now():
        return {"trust": None}
    root = pki.fingerprint(pki.certificates(authority)[-1])
    response = {"trust": {"chain": authority.chain, "root": root}}
    if host.telemetry.get("sync") != "ready" or host.telemetry.get("root") != root:
        return response
    items = DriverAssignment.objects.filter(host=host)
    if items.filter(status="activating").exists():
        return response
    item = (
        items.filter(status="waiting", rollout__paused=False, rollout__wave=F("wave"))
        .order_by("rollout__created_at")
        .first()
    )
    if not item:
        return response
    roll = DriverRollout.objects.select_for_update().get(pk=item.rollout_id)
    if roll.paused or roll.wave != item.wave:
        return response
    row = roll.artifact
    try:
        platform = eligible(row)
        check(authority.pk == row.authority_id and platform == host.agent.plat)
    except Exception:
        pause(roll, host.agent, "Enrollment, platform or signing provider changed.")
        return response
    item.status = "activating"
    item.save()
    response["activation"] = dict(
        id=str(item.pk),
        manifest=row.manifest,
        signature=row.signature,
        platform=platform,
        arch=host.agent.goarch,
        watchdog=roll.watchdog_seconds,
        allow_unsigned_or_test_signed_kernel_driver=roll.allow_unsigned_or_test_signed_kernel_driver,
    )
    audit(
        host.agent, "agent", f"Driver activation {item.pk} in rollout {roll.id} issued."
    )
    return response


def tick():
    now = timezone.now()
    for row in SigningProvider.objects.filter(
        revoked=False, expires_at__lte=now + timedelta(days=60)
    ):
        band = pki.warning(row)
        if band is not None and SigningProvider.objects.filter(
            pk=row.pk, warning=row.warning
        ).exclude(warning=band).update(warning=band):
            msg = (
                f"Signing provider {row.name} ({row.pk}) expires within {band} days."
                if band
                else f"Signing provider {row.pk} expired."
            )
            audit(None, "signing", msg)
            alert(None, msg)
    # sign() ends within its 1100 s hard limit; a longer claim lost its worker
    for job in SigningArtifact.objects.filter(
        Q(started_at__lt=now - timedelta(minutes=20)) | Q(started_at=None),
        status="processing",
    ):
        if SigningArtifact.objects.filter(
            pk=job.pk, status="processing", started_at=job.started_at
        ).update(
            status="failed",
            detail="The signing worker stopped. Submit the artifact again.",
        ):
            audit(None, "signing", f"Signature {job.id} failed: the worker stopped.")
            for part in ("input", "bundle", "signed"):
                signing_jobs.path(job, part).unlink(missing_ok=True)
    for job in SigningArtifact.objects.filter(
        status__in=["pending", "queued"]
    ).order_by("created_at")[:100]:
        signing_jobs.sign.delay(str(job.pk))
    for pk in DriverRollout.objects.exclude(wave="done").values_list("pk", flat=True):
        with transaction.atomic():
            roll = DriverRollout.objects.select_for_update().get(pk=pk)
            for item in roll.driverassignment_set.filter(
                status="activating",
                updated_at__lte=now - timedelta(seconds=roll.watchdog_seconds),
            ):
                item.status = "timeout"
                item.detail = "No health acknowledgment within watchdog window."
                item.save()
                audit(
                    item.host.agent,
                    "signing",
                    f"Watchdog timeout for {item.id} in {roll.id}.",
                )
            evaluate(roll, now)

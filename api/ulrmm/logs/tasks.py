# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

from datetime import timedelta

from django.db.models import F
from django.db.models.functions import Coalesce, Greatest
from django.utils import timezone as djangotime

from ulrmm.celery import app
from ulrmm.constants import PA_FINAL

BATCH = 10_000


def _prune(model, older_than_days: int, stamp=F("entry_time"), **match) -> None:
    if older_than_days < 0:
        return
    cutoff = djangotime.now() - timedelta(days=older_than_days)
    old = (
        model.objects.alias(stamp=stamp)
        .filter(stamp__lt=cutoff, **match)
        .order_by("pk")
    )
    # batches keep each DELETE short on big tables
    while ids := list(old.values_list("pk", flat=True)[:BATCH]):
        model.objects.filter(pk__in=ids).delete()


@app.task
def prune_debug_log(older_than_days: int) -> str:
    from .models import DebugLog

    _prune(DebugLog, older_than_days)
    return "ok"


@app.task
def prune_audit_log(older_than_days: int) -> str:
    from .models import AuditLog

    _prune(AuditLog, older_than_days)
    return "ok"


@app.task
def prune_pending_actions(older_than_days: int) -> str:
    from .models import PendingAction

    # a queued run counts from its end, it can wait for weeks
    ended = Coalesce(Greatest("sent_at", "expires_at"), "entry_time")
    _prune(PendingAction, older_than_days, ended, status__in=PA_FINAL)
    return "ok"

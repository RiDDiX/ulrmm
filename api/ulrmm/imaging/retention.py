# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Which verified points of one device and target retention keeps (contract 8.1)."""

from datetime import UTC, datetime

TIERS = (
    ("hourly", "%Y-%m-%d %H"),
    ("daily", "%Y-%m-%d"),
    ("weekly", "%G-W%V"),
    ("monthly", "%Y-%m"),
    ("yearly", "%Y"),
)


def when(point):
    # points from before the snapshot time existed count by their creation; a
    # snapshot time ahead of the server clock never makes a point the newest
    at = point.snapshot_at
    return at if at and at <= datetime.now(UTC) else point.created_at


def plan(points, keep_last, gfs, zone, open_ids):
    """{point id: [rule, ...]}; a point without rules is deleted."""
    now = datetime.now(UTC)
    order = sorted(
        points, key=lambda p: (when(p), p.created_at, str(p.id)), reverse=True
    )
    rules = {p.id: [] for p in order}
    if order:
        rules[order[0].id].append("newest")
    # an unacknowledged abnormal change stops retention of the device and target
    paused = any(p.suspicious_at and not p.acknowledged_at for p in order)
    for p in order:
        if p.protected:
            rules[p.id].append("protected")
        if p.id in open_ids:
            rules[p.id].append("restore")
        if p.locked_until and p.locked_until > now:
            rules[p.id].append("locked")
        # a manual delete waits for its time, when the tick removes it
        if p.delete_after:
            rules[p.id].append("pending_delete")
        if paused:
            rules[p.id].append("suspicious")
    for p in order[:keep_last]:
        rules[p.id].append("keep_last")
    for tier, fmt in TIERS:
        n = gfs.get(tier, 0)
        if not n:
            continue
        seen = []
        for p in order:
            key = when(p).astimezone(zone).strftime(fmt)
            if key in seen:
                continue
            if len(seen) == n:
                break
            seen.append(key)
            rules[p.id].append(f"{tier} {key}")
    if not keep_last and not any(gfs.get(tier, 0) for tier, _ in TIERS):
        for p in order:
            rules[p.id].append("all")
    return rules


def weakens(old, new):
    """Whether new points lose encryption, zero knowledge or part of their lock."""
    a, b = old.get("protection"), new.get("protection")
    if not a:
        return False
    return (
        not b
        or (a["mode"] == "zk" and b["mode"] != "zk")
        or b["lock_days"] < a["lock_days"]
        or (
            a["lock_days"] > 0
            and a["lock_mode"] == "compliance"
            and b["lock_mode"] != "compliance"
        )
    )


def shortens(old, new):
    """Whether the effective settings `new` let retention keep less than `old`:
    fewer points per rule, a shorter hold or a lower quota (0: none), or protect
    new points less."""

    def counts(v):
        gfs = v.get("gfs") or {}
        kept = [v.get("keep_last", 0), *(gfs.get(tier, 0) for tier, _ in TIERS)]
        # no rule keeps every point
        return kept if any(kept) else None

    def quota(v):
        return v.get("quota_bytes") or float("inf")

    a, b = counts(old), counts(new)
    return (
        weakens(old, new)
        or (b is not None and (a is None or any(y < x for x, y in zip(a, b))))
        or new.get("hold_days", 0) < old.get("hold_days", 0)
        or quota(new) < quota(old)
    )

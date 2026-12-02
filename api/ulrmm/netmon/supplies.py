# SPDX-FileCopyrightText: 2026 RiDDiX / Maximilian Hammerschmid
# SPDX-License-Identifier: FSL-1.1-ALv2

"""Printer supply history: pages per day, the last refill, days left.

plain values in, no django. A history is [(day, percent)] in day order with
known percents only.
"""

import datetime as dt
import math

HISTORY_DAYS = 90
PAGES_DAYS = 30
# a forecast or a page rate needs readings this many days apart
MIN_SPAN = 7
MIN_DROP = 5
# a rise of this many points is a new cartridge
REFILL = 15


def pages_per_day(points) -> float | None:
    """points: [(day, pages)] in day order. A counter that went back was
    reset or replaced, the rate counts from its last step back."""
    points = [(day, pages) for day, pages in points if pages is not None]
    for i in range(len(points) - 1, 0, -1):
        if points[i][1] < points[i - 1][1]:
            points = points[i:]
            break
    if len(points) < 2:
        return None
    (first_day, first), (last_day, last) = points[0], points[-1]
    days = (last_day - first_day).days
    if days < MIN_SPAN:
        return None
    return round((last - first) / days, 1)


def replaced(history) -> dt.date | None:
    """The latest day whose percent rose by REFILL points or more over the
    reading before it."""
    for (_, before), (day, percent) in reversed(list(zip(history, history[1:]))):
        if percent - before >= REFILL:
            return day
    return None


def days_left(history) -> int | None:
    """Days until empty from the least-squares slope since the last refill."""
    if start := replaced(history):
        history = [(day, p) for day, p in history if day >= start]
    if len(history) < 2:
        return None
    first_day = history[0][0]
    xs = [(day - first_day).days for day, _ in history]
    ys = [p for _, p in history]
    if xs[-1] < MIN_SPAN or ys[0] - ys[-1] < MIN_DROP:
        return None
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sum(
        (x - mx) ** 2 for x in xs
    )
    if slope >= 0:
        return None
    return math.ceil(ys[-1] / -slope)


def _key_order(key: str) -> list[int]:
    return [int(p) for p in key.split(".") if p.isdigit()]


def report(printer, readings, today: dt.date, threshold=None) -> dict:
    """The supplies of the last printer block with their history. When the
    last poll read none, the readings of the newest day stand in, low by the
    printer monitor's threshold. A supply without a reading of today gets no
    forecast. readings: {day, key, name, color, percent, pages} in day
    order."""
    since = today - dt.timedelta(days=HISTORY_DAYS)
    pages_since = today - dt.timedelta(days=PAGES_DAYS)
    histories: dict[str, list] = {}
    pages, latest = {}, {}
    for r in readings:
        if r["day"] < since:
            continue
        latest[r["key"]] = r
        if r["percent"] is not None:
            histories.setdefault(r["key"], []).append((r["day"], r["percent"]))
        if r["pages"] is not None and r["day"] >= pages_since:
            pages[r["day"]] = r["pages"]

    current = (printer or {}).get("supplies")
    if not current:
        # a supply missing on the newest day is gone, not current
        newest = max((r["day"] for r in latest.values()), default=today)
        current = []
        for key in sorted(latest, key=_key_order):
            r = latest[key]
            if r["day"] != newest:
                continue
            level = r["percent"]
            low = level is not None and threshold is not None and level <= threshold
            current.append(
                {**{k: r[k] for k in ("key", "name", "color", "percent")}, "low": low}
            )
    supplies = []
    for s in current:
        key = s.get("key")
        history = histories.get(key, [])
        day = replaced(history)
        percent = s.get("percent")
        # polling can be off while the last block stays
        fresh = key in latest and latest[key]["day"] == today
        supplies.append(
            {
                "key": key,
                "name": s.get("name", ""),
                "color": s.get("color", ""),
                "percent": percent,
                # results stored before the state existed
                "state": s.get("state") or ("unknown" if percent is None else "ok"),
                "low": bool(s.get("low")),
                "history": [[d.isoformat(), p] for d, p in history],
                "replaced": day.isoformat() if day else None,
                # no forecast from old readings or without a level now
                "days_left": (
                    days_left(history) if fresh and percent is not None else None
                ),
            }
        )
    return {
        "printer": printer or None,
        "pages_per_day": pages_per_day(sorted(pages.items())),
        "supplies": supplies,
    }

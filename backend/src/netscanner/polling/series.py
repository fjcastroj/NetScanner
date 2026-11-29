# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The rate series of one interface, with the flags of agent restarts (D8, D9).

Samples of an interface taken at or after a restart of its device are
flagged ``mapping_not_verified`` while the restart is unverified, and
``mapping_changed`` once it was checked and the interface ended as changed;
an interface that ended as ``same`` loses the flag. Only interfaces copied in
the restart record (actively selected when it was detected) are affected.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from netscanner.polling.rates import RateGap, RatePoint, Sample, rate_series
from netscanner.store import monitoring, polling
from netscanner.store.monitoring import QUERY_GAP, SAMPLE, SeriesPosition
from netscanner.store.service import Store

SAMPLE_FIELDS = (
    "sys_uptime",
    "in_octets",
    "out_octets",
    "in_errors",
    "out_errors",
    "in_discards",
    "out_discards",
    "discontinuity_time",
    "speed_bps",
    "if_type",
)


def mapping_flag(
    interface_id: int, sampled_at: datetime, restarts: Iterable[dict[str, Any]]
) -> str | None:
    flag = None
    for restart in restarts:
        if sampled_at < restart["detected_at"]:
            continue
        copied = {c["interface_id"] for c in restart["interfaces"]}
        if interface_id not in copied:
            continue
        if restart["results"] is None:
            return "mapping_not_verified"
        if restart["results"].get(str(interface_id)) == "changed":
            flag = "mapping_changed"
    return flag


def to_sample(row: dict[str, Any], restarts: list[dict[str, Any]]) -> Sample:
    values = {name: (int(row[name]) if row[name] is not None else None) for name in SAMPLE_FIELDS}
    return Sample(
        id=row["id"],
        query_id=row["query_id"],
        selection_id=row["selection_id"],
        sampled_at=row["sampled_at"],
        counter_width=row["counter_width"],
        status=row["status"],
        mapping=mapping_flag(row["interface_id"], row["sampled_at"], restarts),
        **values,
    )


async def interface_series(
    store: Store, interface_id: int, device_id: int, since: datetime, until: datetime
) -> list[RatePoint | RateGap]:
    rows = await store.interface_samples(interface_id, since, until)
    restarts = await store.device_restarts(device_id)
    return rate_series(to_sample(row, restarts) for row in rows)


@dataclass(frozen=True)
class QueryGap:
    start: datetime
    end: datetime
    query_ids: tuple[int]
    reason: str


SeriesItem = RatePoint | RateGap | QueryGap


async def series_page(
    store: Store,
    interface_id: int,
    since: datetime,
    until: datetime,
    after: SeriesPosition | None,
    limit: int,
) -> tuple[list[SeriesItem], SeriesPosition | None] | None:
    """Merge sample pairs and failed-query gaps. A page includes a lookahead item."""
    async with store.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        device_id = await monitoring.interface_device(conn, interface_id)
        if device_id is None:
            return None
        restarts = await polling.device_restarts(conn, device_id)
        previous = await monitoring.previous_sample(conn, interface_id, since, after)
        gaps = await monitoring.query_gaps(
            conn, interface_id, device_id, since, until, after, limit + 1
        )

        items: list[tuple[SeriesPosition, SeriesItem]] = []
        position = after
        batch = max(64, limit + 1)
        while len(items) <= limit:
            rows = await monitoring.series_samples(
                conn, interface_id, since, until, position, batch
            )
            if not rows:
                break
            window = [*([previous] if previous is not None else []), *rows]
            for item in rate_series(to_sample(row, restarts) for row in window):
                items.append(((item.end, SAMPLE, item.sample_ids[1]), item))
            if len(rows) < batch:
                break
            previous = rows[-1]
            position = (previous["sampled_at"], SAMPLE, previous["id"])

    for gap in gaps:
        time = gap["started_at"]
        query_id = gap["id"]
        items.append(
            ((time, QUERY_GAP, query_id), QueryGap(time, time, (query_id,), gap["outcome"]))
        )
    items.sort(key=lambda pair: pair[0])
    page = [item for _, item in items[:limit]]
    return page, items[limit - 1][0] if len(items) > limit else None


async def monitoring_view(store: Store, interval: int, max_interfaces: int) -> dict[str, Any]:
    """The monitored interfaces and, for the page, the overrun count and the ceiling."""
    async with store.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        selections, samples, queries = await monitoring.monitoring_snapshot(conn)
        restarts = {
            device_id: await polling.device_restarts(conn, device_id)
            for device_id in {item["device_id"] for item in selections}
        }
        overruns = await polling.consecutive_overruns(conn)

    now = store.clock()
    items = []
    for selection in selections:
        selection_samples = samples.get(selection["selection_id"], [])
        latest = selection_samples[-1]["sampled_at"] if selection_samples else None
        age = max(0.0, (now - latest).total_seconds()) if latest is not None else None
        status = "no_sample" if age is None else "not_current" if age > 3 * interval else "current"
        # At most two samples per selection: at most one pair, the latest one.
        points = rate_series(
            to_sample(row, restarts[selection["device_id"]]) for row in selection_samples
        )
        last = points[-1] if points else None
        items.append(
            {
                **selection,
                "latest_sample_at": latest,
                "sample_age_s": age,
                "status": status,
                "latest_rates": last if isinstance(last, RatePoint) else None,
                # The latest pair is a gap: its reason, so the page needs no series request.
                "latest_rate_gap": {"reason": last.reason, "start": last.start, "end": last.end}
                if isinstance(last, RateGap)
                else None,
                "latest_query": queries.get(selection["device_id"]),
            }
        )
    return {"items": items, "consecutive_overruns": overruns, "max_interfaces": max_interfaces}

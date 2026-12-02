# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Basic deviations (RF-27, design D9), computed when reading and never stored.

For a key of a dimension on an agent's device, in interval t, the baseline B
is the up to ``baseline_intervals`` previous intervals in which the key
appears, looking back at most ``LOOKBACK_FACTOR`` times that many intervals.
A deviation is reported when bytes(t) > factor × mean(B), with samples(t) ≥
``min_samples`` and |B| ≥ ``min_baseline``. A key that exceeds the factor
without enough samples or baseline is listed as insufficient; a key with no
baseline at all (new, or back from "other") raises nothing.

Dimensions: ``sender``, ``receiver``, ``protocol`` (the top aggregates, never
``other``) and ``interface`` (key ``<ifIndex>/in`` or ``<ifIndex>/out``).

add-netflow-v5-input D11: the rule runs per source, on that source's series,
never mixing sFlow and NetFlow. For NetFlow the series sum every part of a
traffic interval; the minimum samples apply to sampled values only (the
sampled packets), and a provisional interval is never evaluated: if it exceeds
the factor it is listed as insufficient with the reason ``provisional``.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    OTHER_KEY,
    flow_receptions,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)
from netscanner.traffic.reading import PROTOCOL, SOURCES, Provisional, Source, device_names

METHOD = "sflow-mean-deviation"
METHODS: dict[str, str] = {"sflow": METHOD, "netflow": "netflow-mean-deviation"}
LOOKBACK_FACTOR = 4


@dataclass(frozen=True)
class Parameters:
    factor: float
    baseline_intervals: int
    min_baseline: int
    min_samples: int


@dataclass(frozen=True)
class Point:
    interval_start: datetime
    bytes: int
    samples: int
    sampled: bool = True  # False: counted or apportioned NetFlow, no sampling error
    provisional: bool = False


type SeriesKey = tuple[int, str, str]  # device, dimension, key


def evaluate(
    series: dict[SeriesKey, list[Point]],
    since: datetime,
    until: datetime,
    params: Parameters,
    lookback: timedelta,
    source: Source = "sflow",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deviations and insufficient cases of the intervals in [since, until), one source."""
    found, insufficient = [], []
    for (device, dimension, key), points in series.items():
        points = sorted(points, key=lambda p: p.interval_start)
        for n, point in enumerate(points):
            if not since <= point.interval_start < until:
                continue
            earlier = [
                p for p in points[:n] if p.interval_start >= point.interval_start - lookback
            ][-params.baseline_intervals :]
            if not earlier:
                continue  # no baseline: a new key raises nothing
            mean = sum(p.bytes for p in earlier) / len(earlier)
            if point.bytes <= params.factor * mean:
                continue
            base = {
                "device_id": device,
                "dimension": dimension,
                "key": key,
                "interval_start": point.interval_start,
                "bytes": point.bytes,
                "samples": point.samples,
                "source": source,
            }
            if point.provisional:
                insufficient.append({**base, "reason": "provisional"})
                continue
            if point.sampled and point.samples < params.min_samples:
                insufficient.append({**base, "reason": "insufficient_samples"})
                continue
            if len(earlier) < params.min_baseline:
                insufficient.append({**base, "reason": "short_baseline"})
                continue
            found.append(
                {
                    **base,
                    "ratio": point.bytes / mean if mean else None,
                    "origin": "inferred",
                    "method": METHODS[source],
                    "evidence": {
                        "factor": params.factor,
                        "mean_bytes": mean,
                        "baseline_intervals": [p.interval_start for p in earlier],
                        "baseline_samples": [p.samples for p in earlier],
                        "samples": point.samples,
                        "min_samples": params.min_samples if point.sampled else None,
                        "min_baseline": params.min_baseline,
                    },
                }
            )
    return sorted(found, key=_order), sorted(insufficient, key=_order)


def _order(d: dict[str, Any]) -> tuple:
    return (d["interval_start"], d["device_id"], d["dimension"], d["key"], d["source"])


async def load_series(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    device_id: int | None = None,
    source: Source = "sflow",
    provisional: Provisional | None = None,
) -> dict[SeriesKey, list[Point]]:
    if source == "netflow":
        return await _netflow_series(conn, since, until, device_id, provisional)
    r, t, a = flow_receptions, traffic_top_aggregates, traffic_interface_aggregates
    where = [
        r.c.interval_start >= since,
        r.c.interval_start < until,
        r.c.protocol == PROTOCOL["sflow"],
    ]
    series: dict[SeriesKey, list[Point]] = defaultdict(list)
    tops = select(t.c.device_id, t.c.dimension, t.c.key, r.c.interval_start, t.c.bytes, t.c.samples)
    tops = tops.join(r, r.c.id == t.c.reception_id).where(*where, t.c.key != OTHER_KEY)
    ifs = select(
        a.c.device_id,
        a.c.if_index,
        r.c.interval_start,
        a.c.in_bytes,
        a.c.in_samples,
        a.c.out_bytes,
        a.c.out_samples,
    )
    ifs = ifs.join(r, r.c.id == a.c.reception_id).where(*where)
    if device_id is not None:
        tops = tops.where(t.c.device_id == device_id)
        ifs = ifs.where(a.c.device_id == device_id)
    for dev, dimension, key, start, bytes_, samples in await conn.execute(tops):
        series[(dev, dimension, key)].append(Point(start, bytes_, samples))
    for dev, if_index, start, ib, isamp, ob, osamp in await conn.execute(ifs):
        if isamp:
            series[(dev, "interface", f"{if_index}/in")].append(Point(start, ib, isamp))
        if osamp:
            series[(dev, "interface", f"{if_index}/out")].append(Point(start, ob, osamp))
    return series


async def _netflow_series(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    device_id: int | None,
    provisional: Provisional | None,
) -> dict[SeriesKey, list[Point]]:
    """NetFlow series: every part of a traffic interval summed, whatever its reception."""
    r, t, a = flow_receptions, traffic_top_aggregates, traffic_interface_aggregates
    series: dict[SeriesKey, list[Point]] = defaultdict(list)

    def late(start: datetime, seconds: int) -> bool:
        return bool(provisional and provisional(start, seconds))

    t_start = func.coalesce(t.c.interval_start, r.c.interval_start)
    tops = (
        select(t.c.device_id, t.c.dimension, t.c.key, t_start, r.c.interval_seconds,
               func.sum(t.c.bytes), func.sum(t.c.samples))
        .join(r, r.c.id == t.c.reception_id)
        .where(t_start >= since, t_start < until, r.c.protocol == PROTOCOL["netflow"],
               t.c.key != OTHER_KEY)
        .group_by(t.c.device_id, t.c.dimension, t.c.key, t_start, r.c.interval_seconds)
    )  # fmt: skip
    a_start = func.coalesce(a.c.interval_start, r.c.interval_start)
    ifs = (
        select(a.c.device_id, a.c.if_index, a_start, r.c.interval_seconds,
               func.sum(a.c.in_bytes), func.sum(a.c.in_samples), func.sum(a.c.in_flows),
               func.sum(a.c.out_bytes), func.sum(a.c.out_samples), func.sum(a.c.out_flows))
        .join(r, r.c.id == a.c.reception_id)
        .where(a_start >= since, a_start < until, r.c.protocol == PROTOCOL["netflow"])
        .group_by(a.c.device_id, a.c.if_index, a_start, r.c.interval_seconds)
    )  # fmt: skip
    if device_id is not None:
        tops = tops.where(t.c.device_id == device_id)
        ifs = ifs.where(a.c.device_id == device_id)
    for dev, dimension, key, start, seconds, bytes_, samples in await conn.execute(tops):
        samples = int(samples)
        series[(dev, dimension, key)].append(
            Point(start, int(bytes_), samples, samples > 0, late(start, seconds))
        )
    for dev, if_index, start, seconds, ib, isamp, iflows, ob, osamp, oflows in await conn.execute(
        ifs
    ):
        for direction, b, samp, flows in (("in", ib, isamp, iflows), ("out", ob, osamp, oflows)):
            if int(samp) or int(flows):
                series[(dev, "interface", f"{if_index}/{direction}")].append(
                    Point(start, int(b), int(samp), int(samp) > 0, late(start, seconds))
                )
    return series


async def deviations(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    params: Parameters,
    interval_seconds: int,
    device_id: int | None = None,
    *,
    provisional: Provisional | None = None,
) -> dict[str, Any]:
    lookback = timedelta(seconds=interval_seconds * params.baseline_intervals * LOOKBACK_FACTOR)
    found: list[dict[str, Any]] = []
    insufficient: list[dict[str, Any]] = []
    for source in SOURCES:
        series = await load_series(conn, since - lookback, until, device_id, source, provisional)
        more_found, more_insufficient = evaluate(series, since, until, params, lookback, source)
        found += more_found
        insufficient += more_insufficient
    found.sort(key=_order)
    insufficient.sort(key=_order)
    names = await device_names(conn, {d["device_id"] for d in (*found, *insufficient)})
    for item in (*found, *insufficient):
        item["sys_name"] = names.get(item["device_id"])
    return {
        "from": since,
        "to": until,
        "parameters": {
            "factor": params.factor,
            "baseline_intervals": params.baseline_intervals,
            "min_baseline": params.min_baseline,
            "min_samples": params.min_samples,
            "lookback_intervals": params.baseline_intervals * LOOKBACK_FACTOR,
        },
        "deviations": found,
        "insufficient": insufficient,
        "limitations": [
            "a key without a baseline (new, or back from other) raises nothing",
            "daily cycles are not modelled",
            "a key below the top N in earlier intervals has no baseline",
        ],
    }

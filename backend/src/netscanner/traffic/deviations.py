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
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    OTHER_KEY,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)
from netscanner.store.models import (
    flow_receptions as sflow_receptions,
)
from netscanner.traffic.reading import device_names

METHOD = "sflow-mean-deviation"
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


type SeriesKey = tuple[int, str, str]  # device, dimension, key


def evaluate(
    series: dict[SeriesKey, list[Point]],
    since: datetime,
    until: datetime,
    params: Parameters,
    lookback: timedelta,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Deviations and insufficient cases of the intervals in [since, until)."""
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
            }
            if point.samples < params.min_samples:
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
                    "method": METHOD,
                    "evidence": {
                        "factor": params.factor,
                        "mean_bytes": mean,
                        "baseline_intervals": [p.interval_start for p in earlier],
                        "baseline_samples": [p.samples for p in earlier],
                        "samples": point.samples,
                        "min_samples": params.min_samples,
                        "min_baseline": params.min_baseline,
                    },
                }
            )
    return sorted(found, key=_order), sorted(insufficient, key=_order)


def _order(d: dict[str, Any]) -> tuple:
    return (d["interval_start"], d["device_id"], d["dimension"], d["key"])


async def load_series(
    conn: AsyncConnection, since: datetime, until: datetime, device_id: int | None = None
) -> dict[SeriesKey, list[Point]]:
    r, t, a = sflow_receptions, traffic_top_aggregates, traffic_interface_aggregates
    where = [r.c.interval_start >= since, r.c.interval_start < until]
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


async def deviations(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    params: Parameters,
    interval_seconds: int,
    device_id: int | None = None,
) -> dict[str, Any]:
    lookback = timedelta(seconds=interval_seconds * params.baseline_intervals * LOOKBACK_FACTOR)
    series = await load_series(conn, since - lookback, until, device_id)
    found, insufficient = evaluate(series, since, until, params, lookback)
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

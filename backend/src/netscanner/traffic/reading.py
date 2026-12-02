# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interface usage, top keys and receiver status over a range (D10, inventory-api delta).

A range selects the intervals that **start** in ``[since, until)``. "No data"
(no reception of a device in an interval) is never shown as zero traffic:
an interface lists only the intervals its agent sent, and rates divide by the
seconds of those intervals only.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    OTHER_KEY,
    devices,
    interfaces,
    sflow_counter_samples,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)
from netscanner.store.models import (
    flow_drops as sflow_drops,
)
from netscanner.store.models import (
    flow_receptions as sflow_receptions,
)
from netscanner.traffic.estimates import Counter, Sum, counter_rates, estimate_view

MAX_INTERVAL = timedelta(seconds=3600)  # the longest interval a setting allows
R = sflow_receptions
A = traffic_interface_aggregates
T = traffic_top_aggregates
C = sflow_counter_samples


def _in_range(since: datetime, until: datetime) -> Any:
    return (R.c.interval_start >= since) & (R.c.interval_start < until)


@dataclass(frozen=True)
class InterfaceRow:
    device_id: int
    interval_start: datetime
    interval_seconds: int
    if_index: int
    interface_id: int | None
    inbound: Sum
    outbound: Sum


async def device_names(conn: AsyncConnection, ids: set[int]) -> dict[int, str | None]:
    if not ids:
        return {}
    rows = await conn.execute(select(devices.c.id, devices.c.sys_name).where(devices.c.id.in_(ids)))
    return dict(rows.all())


async def load_interface_rows(
    conn: AsyncConnection, since: datetime, until: datetime, device_id: int | None = None
) -> list[InterfaceRow]:
    traffic_interval = func.coalesce(A.c.interval_start, R.c.interval_start)
    query = (
        select(
            *(c for c in A.c if c.name != "interval_start"),
            traffic_interval.label("interval_start"),
            R.c.interval_seconds,
        )
        .join(R, R.c.id == A.c.reception_id)
        .where(_in_range(since, until))
        .order_by(A.c.device_id, A.c.if_index, R.c.interval_start)
    )
    if device_id is not None:
        query = query.where(A.c.device_id == device_id)
    out = []
    for r in (await conn.execute(query)).mappings():
        rates = {"min_rate": r["min_rate"], "max_rate": r["max_rate"]}
        out.append(
            InterfaceRow(
                r["device_id"],
                r["interval_start"],
                r["interval_seconds"],
                r["if_index"],
                r["interface_id"],
                Sum(r["in_bytes"], r["in_frames"], r["in_samples"], r["in_variance"],
                    **(rates if r["in_samples"] else {}), drops=r["drops"]),
                Sum(r["out_bytes"], r["out_frames"], r["out_samples"], r["out_variance"],
                    **(rates if r["out_samples"] else {})),
            )
        )  # fmt: skip
    return out


@dataclass(frozen=True)
class CounterRow:
    device_id: int
    if_index: int
    interval_start: datetime
    counter: Counter


async def load_counter_rows(
    conn: AsyncConnection, since: datetime, until: datetime, device_id: int | None = None
) -> list[CounterRow]:
    """Counter samples of the range, and of the interval before it (for the first pair)."""
    query = (
        select(C.c.device_id, C.c.if_index, R.c.interval_start, C.c.received_at,
               C.c.in_octets, C.c.out_octets)
        .join(R, R.c.id == C.c.reception_id)
        .where(_in_range(since - MAX_INTERVAL, until))
        .order_by(C.c.device_id, C.c.if_index, C.c.received_at, C.c.id)
    )  # fmt: skip
    if device_id is not None:
        query = query.where(C.c.device_id == device_id)
    return [
        CounterRow(d, i, start, Counter(at, int(in_o), int(out_o)))
        for d, i, start, at, in_o, out_o in (await conn.execute(query))
    ]


async def _reception_seconds(
    conn: AsyncConnection, since: datetime, until: datetime
) -> dict[int, int]:
    """Seconds covered by each device's receptions in the range (one per interval)."""
    sub = (
        select(R.c.device_id, R.c.interval_start, func.max(R.c.interval_seconds).label("s"))
        .where(_in_range(since, until))
        .group_by(R.c.device_id, R.c.interval_start)
        .subquery()
    )
    rows = await conn.execute(select(sub.c.device_id, func.sum(sub.c.s)).group_by(sub.c.device_id))
    return {device: int(seconds) for device, seconds in rows}


async def _interface_names(conn: AsyncConnection, ids: set[int]) -> dict[int, str | None]:
    if not ids:
        return {}
    rows = await conn.execute(
        select(interfaces.c.id, func.coalesce(interfaces.c.if_name, interfaces.c.if_descr)).where(
            interfaces.c.id.in_(ids)
        )
    )
    return dict(rows.all())


def _pair_rates(counters: list[CounterRow]) -> dict[tuple[int, int, datetime], dict[str, Any]]:
    """Counter-sample rate of each interval against the previous counter sample."""
    out: dict[tuple[int, int, datetime], dict[str, Any]] = {}
    for previous, current in pairwise(counters):
        if (previous.device_id, previous.if_index) != (current.device_id, current.if_index):
            continue
        key = (current.device_id, current.if_index, current.interval_start)
        out[key] = counter_rates(previous.counter, current.counter)
    return out


async def interface_usage(
    conn: AsyncConnection, since: datetime, until: datetime, device_id: int | None = None
) -> dict[str, Any]:
    rows = await load_interface_rows(conn, since, until, device_id)
    counters = await load_counter_rows(conn, since, until, device_id)
    rates = _pair_rates(counters)
    seconds = await _reception_seconds(conn, since, until)
    names = await device_names(conn, {r.device_id for r in rows})
    if_names = await _interface_names(conn, {r.interface_id for r in rows if r.interface_id})
    grouped: dict[int, dict[int, list[InterfaceRow]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        grouped[r.device_id][r.if_index].append(r)
    out_devices = []
    for dev, by_index in grouped.items():
        items = []
        for if_index, series in by_index.items():
            total_in, total_out = Sum(), Sum()
            intervals = []
            for r in series:
                total_in.add(r.inbound)
                total_out.add(r.outbound)
                intervals.append(
                    {
                        "start": r.interval_start,
                        "seconds": r.interval_seconds,
                        "in": estimate_view(r.inbound, r.interval_seconds),
                        "out": estimate_view(r.outbound, r.interval_seconds),
                        "counter": rates.get((dev, if_index, r.interval_start)),
                    }
                )
            interface_id = series[0].interface_id
            items.append(
                {
                    "if_index": if_index,
                    "interface_id": interface_id,
                    "name": if_names.get(interface_id) if interface_id else None,
                    "in_inventory": interface_id is not None,
                    "in": estimate_view(total_in, seconds.get(dev)),
                    "out": estimate_view(total_out, seconds.get(dev)),
                    "intervals": intervals,
                }
            )
        out_devices.append(
            {
                "device_id": dev,
                "sys_name": names.get(dev),
                "seconds": seconds.get(dev, 0),
                "interfaces": items,
            }
        )
    return {"from": since, "to": until, "devices": out_devices}


async def top(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    dimension: str,
    limit: int,
    device_id: int | None = None,
) -> dict[str, Any]:
    """The keys with the most estimated bytes over the range, then ``other`` (D8)."""
    query = (
        select(
            T.c.key,
            func.sum(T.c.bytes),
            func.sum(T.c.frames),
            func.sum(T.c.samples),
            func.sum(T.c.variance),
            func.min(T.c.min_rate),
            func.max(T.c.max_rate),
        )
        .join(R, R.c.id == T.c.reception_id)
        .where(_in_range(since, until), T.c.dimension == dimension)
        .group_by(T.c.key)
    )
    if device_id is not None:
        query = query.where(T.c.device_id == device_id)
    sums = {
        key: Sum(int(b), int(f), int(s), float(v), int(lo), int(hi))
        for key, b, f, s, v, lo, hi in (await conn.execute(query))
    }
    other = sums.pop(OTHER_KEY, Sum())
    total = Sum()
    for s in (*sums.values(), other):
        total.add(s)
    ranked = sorted(sums.items(), key=lambda kv: (-kv[1].bytes, kv[0]))
    for _, rest in ranked[limit:]:
        other.add(rest)
    seconds = (until - since).total_seconds()
    items = [{"key": key, **estimate_view(s, None)} for key, s in ranked[:limit]]
    return {
        "from": since,
        "to": until,
        "dimension": dimension,
        "device_id": device_id,
        "items": items,
        "other": estimate_view(other, None) if other.samples else None,
        "total_bytes": total.bytes,
        "range_seconds": seconds,
    }


async def status(conn: AsyncConnection, since: datetime, until: datetime) -> dict[str, Any]:
    """Accepted datagrams per agent and interval, and drops per reason (counts only)."""
    receptions = (
        await conn.execute(
            select(R).where(_in_range(since, until)).order_by(R.c.interval_start, R.c.device_id)
        )
    ).mappings()
    accepted = []
    ids: set[int] = set()
    for r in receptions:
        ids.add(r["device_id"])
        accepted.append(
            {
                "interval_start": r["interval_start"],
                "interval_seconds": r["interval_seconds"],
                "device_id": r["device_id"],
                "agent_address": str(r["exporter_address"]),
                "datagrams": r["datagrams"],
                "sequence_gaps": r["sequence_gaps"],
                "skipped": r["skipped"],
                "key_limit": r["key_limit"],
            }
        )
    names = await device_names(conn, ids)
    for item in accepted:
        item["sys_name"] = names.get(item["device_id"])
    drops = [
        {"interval_start": start, "reason": reason, "protocol": protocol or None, "count": count}
        for start, reason, protocol, count in (
            await conn.execute(
                select(
                    sflow_drops.c.interval_start,
                    sflow_drops.c.reason,
                    sflow_drops.c.protocol,
                    sflow_drops.c.count,
                )
                .where(sflow_drops.c.interval_start >= since, sflow_drops.c.interval_start < until)
                .order_by(
                    sflow_drops.c.interval_start, sflow_drops.c.reason, sflow_drops.c.protocol
                )
            )
        )
    ]
    by_reason: dict[str, int] = defaultdict(int)
    by_protocol: dict[str, int] = defaultdict(int)
    for d in drops:
        by_reason[d["reason"]] += d["count"]
        if d["protocol"]:
            by_protocol[d["protocol"]] += d["count"]
    return {
        "from": since,
        "to": until,
        "accepted": accepted,
        "accepted_total": sum(a["datagrams"] for a in accepted),
        "drops": drops,
        "drops_by_reason": dict(by_reason),
        "drops_by_protocol": dict(by_protocol),
    }

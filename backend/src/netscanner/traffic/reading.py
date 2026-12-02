# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interface usage, top keys and receiver status over a range.

add-sflow-analysis D10 and add-netflow-v5-input D7, D8, D11. A range selects the
traffic intervals that **start** in ``[since, until)``: the reception's own
interval for sFlow, and for NetFlow the interval a part was placed in, which
may be earlier than its reception (a late part). "No data" (no reception of a
device in an interval) is never shown as zero traffic: an interface lists only
the intervals its device sent, and rates divide by the seconds of those
intervals only.

sFlow values are read as before, one per reception, each with its source.
NetFlow values sum the parts of every reception and basis of a traffic
interval, are observed only when every part is counted, and are provisional
while later flows can still add to them. The sources are never added together:
a device that sends both appears once per source.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import pairwise
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    OTHER_KEY,
    devices,
    flow_drops,
    flow_receptions,
    interfaces,
    sflow_counter_samples,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)
from netscanner.traffic.estimates import (
    Counter,
    Sum,
    Value,
    counter_rates,
    estimate_view,
    netflow_view,
)

type Source = Literal["sflow", "netflow"]
SOURCES: tuple[Source, ...] = ("sflow", "netflow")
PROTOCOL: dict[str, str] = {"sflow": "sflow/5", "netflow": "netflow/5"}
MAX_INTERVAL = timedelta(seconds=3600)  # the longest interval a setting allows
MISMATCH_PORTS = "assignment_mismatch_ports"
R = flow_receptions
A = traffic_interface_aggregates
T = traffic_top_aggregates
C = sflow_counter_samples


def _in_range(since: datetime, until: datetime) -> Any:
    return (R.c.interval_start >= since) & (R.c.interval_start < until)


def _traffic(table: Any) -> Any:
    """The traffic interval of an aggregate row: its own, or its reception's (NULL)."""
    return func.coalesce(table.c.interval_start, R.c.interval_start)


def _in_traffic_range(table: Any, since: datetime, until: datetime) -> Any:
    t = _traffic(table)
    return (t >= since) & (t < until)


@dataclass(frozen=True)
class Provisional:
    """When a NetFlow traffic interval is final: its end plus the active timeout and
    one interval (add-netflow-v5-input D8)."""

    now: datetime
    active_timeout_seconds: int

    def __call__(self, start: datetime, seconds: int) -> bool:
        final = start + timedelta(seconds=2 * seconds + self.active_timeout_seconds)
        return self.now < final


@dataclass(frozen=True)
class InterfaceRow:
    device_id: int
    interval_start: datetime
    interval_seconds: int
    if_index: int
    interface_id: int | None
    inbound: Sum
    outbound: Sum
    basis: str = "sampled"
    flows_lost: bool = False
    apportioned: bool = False


async def device_names(conn: AsyncConnection, ids: set[int]) -> dict[int, str | None]:
    if not ids:
        return {}
    rows = await conn.execute(select(devices.c.id, devices.c.sys_name).where(devices.c.id.in_(ids)))
    return dict(rows.all())


async def load_interface_rows(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    device_id: int | None = None,
    source: Source = "sflow",
) -> list[InterfaceRow]:
    """Interface rows of one source whose traffic interval starts in the range."""
    traffic_interval = _traffic(A)
    query = (
        select(
            *(c for c in A.c if c.name != "interval_start"),
            traffic_interval.label("interval_start"),
            R.c.interval_seconds,
            R.c.lost_flows,
        )
        .join(R, R.c.id == A.c.reception_id)
        .where(_in_traffic_range(A, since, until), R.c.protocol == PROTOCOL[source])
        .order_by(A.c.device_id, A.c.if_index, traffic_interval)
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
                    **(rates if r["in_samples"] else {}), drops=r["drops"], flows=r["in_flows"]),
                Sum(r["out_bytes"], r["out_frames"], r["out_samples"], r["out_variance"],
                    **(rates if r["out_samples"] else {}), flows=r["out_flows"]),
                r["basis"],
                r["lost_flows"] > 0,
                r["apportioned"],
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
    """Seconds covered by each device's sFlow receptions in the range (one per interval)."""
    sub = (
        select(R.c.device_id, R.c.interval_start, func.max(R.c.interval_seconds).label("s"))
        .where(_in_range(since, until), R.c.protocol == PROTOCOL["sflow"])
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


async def _attributions(
    conn: AsyncConnection, since: datetime, until: datetime
) -> dict[tuple[int, str], dict[str, Any]]:
    """How each device of each source was attributed in the range (D5, D11)."""
    rows = await conn.execute(
        select(R.c.device_id, R.c.protocol, R.c.attribution_method, R.c.attribution_origin)
        .where(_in_range(since, until))
        .distinct()
        .order_by(R.c.device_id, R.c.protocol, R.c.attribution_method)
    )
    out: dict[tuple[int, str], dict[str, Any]] = {}
    for device, protocol, method, origin in rows:
        source = "sflow" if protocol == PROTOCOL["sflow"] else "netflow"
        found = out.setdefault((device, source), {"origin": origin, "methods": []})
        found["methods"].append(method)
        if origin == "inferred":
            found["origin"] = "inferred"
    return out


def _pair_rates(counters: list[CounterRow]) -> dict[tuple[int, int, datetime], dict[str, Any]]:
    """Counter-sample rate of each interval against the previous counter sample."""
    out: dict[tuple[int, int, datetime], dict[str, Any]] = {}
    for previous, current in pairwise(counters):
        if (previous.device_id, previous.if_index) != (current.device_id, current.if_index):
            continue
        key = (current.device_id, current.if_index, current.interval_start)
        out[key] = counter_rates(previous.counter, current.counter)
    return out


async def _sflow_devices(
    conn: AsyncConnection, since: datetime, until: datetime, device_id: int | None
) -> tuple[list[dict[str, Any]], set[int]]:
    rows = await load_interface_rows(conn, since, until, device_id)
    names = await device_names(conn, {r.device_id for r in rows})
    counters = await load_counter_rows(conn, since, until, device_id)
    rates = _pair_rates(counters)
    seconds = await _reception_seconds(conn, since, until)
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
                        "provisional": False,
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
                "source": "sflow",
            }
        )
    return out_devices, set(grouped)


@dataclass
class _Interval:
    seconds: int
    inbound: Value = field(default_factory=Value)
    outbound: Value = field(default_factory=Value)


async def _netflow_devices(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    device_id: int | None,
    provisional: Provisional | None,
) -> tuple[list[dict[str, Any]], set[int]]:
    rows = await load_interface_rows(conn, since, until, device_id, "netflow")
    if_names = await _interface_names(conn, {r.interface_id for r in rows if r.interface_id})
    grouped: dict[int, dict[int, dict[datetime, _Interval]]] = defaultdict(
        lambda: defaultdict(dict)
    )
    interface_ids: dict[tuple[int, int], int | None] = {}
    covered: dict[int, dict[datetime, int]] = defaultdict(dict)
    for r in rows:
        found = grouped[r.device_id][r.if_index].setdefault(
            r.interval_start, _Interval(r.interval_seconds)
        )
        found.inbound.add(r.basis, r.inbound, flows_lost=r.flows_lost, apportioned=r.apportioned)
        found.outbound.add(r.basis, r.outbound, flows_lost=r.flows_lost, apportioned=r.apportioned)
        interface_ids[(r.device_id, r.if_index)] = r.interface_id
        covered[r.device_id][r.interval_start] = r.interval_seconds
    out_devices = []
    for dev, by_index in grouped.items():
        dev_seconds = sum(covered[dev].values())
        items = []
        for if_index, by_start in by_index.items():
            total_in, total_out = Value(), Value()
            intervals = []
            for start, iv in sorted(by_start.items()):
                total_in.merge(iv.inbound)
                total_out.merge(iv.outbound)
                late = provisional(start, iv.seconds) if provisional else None
                intervals.append(
                    {
                        "start": start,
                        "seconds": iv.seconds,
                        "in": netflow_view(iv.inbound, iv.seconds, provisional=late),
                        "out": netflow_view(iv.outbound, iv.seconds, provisional=late),
                        "counter": None,
                        "provisional": late,
                    }
                )
            interface_id = interface_ids[(dev, if_index)]
            items.append(
                {
                    "if_index": if_index,
                    "interface_id": interface_id,
                    "name": if_names.get(interface_id) if interface_id else None,
                    "in_inventory": interface_id is not None,
                    "in": netflow_view(total_in, dev_seconds),
                    "out": netflow_view(total_out, dev_seconds),
                    "intervals": intervals,
                }
            )
        out_devices.append(
            {"device_id": dev, "seconds": dev_seconds, "interfaces": items, "source": "netflow"}
        )
    return out_devices, set(grouped)


async def interface_usage(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    device_id: int | None = None,
    *,
    provisional: Provisional | None = None,
) -> dict[str, Any]:
    sflow, _ = await _sflow_devices(conn, since, until, device_id)
    netflow, netflow_ids = await _netflow_devices(conn, since, until, device_id, provisional)
    names = await device_names(conn, netflow_ids)
    # Late NetFlow parts come from receptions up to an active timeout and an interval later.
    attributions = await _attributions(conn, since, until + 2 * MAX_INTERVAL)
    for d in netflow:
        d["sys_name"] = names.get(d["device_id"])
    for d in (*sflow, *netflow):
        d["attribution"] = attributions.get((d["device_id"], d["source"]))
    return {"from": since, "to": until, "devices": [*sflow, *netflow]}


async def top(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    dimension: str,
    limit: int,
    device_id: int | None = None,
    source: Source = "sflow",
) -> dict[str, Any]:
    """The keys with the most bytes of one source over the range, then ``other`` (D8)."""
    if source == "netflow":
        return await _netflow_top(conn, since, until, dimension, limit, device_id)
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
        .where(
            _in_traffic_range(T, since, until),
            T.c.dimension == dimension,
            R.c.protocol == PROTOCOL["sflow"],
        )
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
        "source": "sflow",
    }


async def _netflow_top(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    dimension: str,
    limit: int,
    device_id: int | None,
) -> dict[str, Any]:
    query = (
        select(
            T.c.key,
            T.c.basis,
            func.sum(T.c.bytes),
            func.sum(T.c.frames),
            func.sum(T.c.samples),
            func.sum(T.c.variance),
            func.min(T.c.min_rate),
            func.max(T.c.max_rate),
            func.sum(T.c.flows),
            func.bool_or(T.c.apportioned),
            func.bool_or(R.c.lost_flows > 0),
        )
        .join(R, R.c.id == T.c.reception_id)
        .where(
            _in_traffic_range(T, since, until),
            T.c.dimension == dimension,
            R.c.protocol == PROTOCOL["netflow"],
        )
        .group_by(T.c.key, T.c.basis)
    )
    if device_id is not None:
        query = query.where(T.c.device_id == device_id)
    values: dict[str, Value] = defaultdict(Value)
    for key, basis, b, f, s, v, lo, hi, flows, apportioned, lost in await conn.execute(query):
        rates = {"min_rate": int(lo), "max_rate": int(hi)} if basis == "sampled" else {}
        part = Sum(int(b), int(f), int(s), float(v), **rates, flows=int(flows))
        values[key].add(basis, part, flows_lost=bool(lost), apportioned=bool(apportioned))
    total = Value()
    for v in values.values():
        total.merge(v)
    other = values.pop(OTHER_KEY, Value())
    ranked = sorted(values.items(), key=lambda kv: (-kv[1].total().bytes, kv[0]))
    for _, rest in ranked[limit:]:
        other.merge(rest)
    return {
        "from": since,
        "to": until,
        "dimension": dimension,
        "device_id": device_id,
        "items": [{"key": key, **netflow_view(v, None)} for key, v in ranked[:limit]],
        "other": netflow_view(other, None) if other.used() else None,
        "total_bytes": total.total().bytes,
        "range_seconds": (until - since).total_seconds(),
        "source": "netflow",
    }


def _mismatches(evidence: Any) -> dict[str, int]:
    if not isinstance(evidence, dict):
        return {}
    ports = evidence.get(MISMATCH_PORTS)
    return {str(k): int(n) for k, n in ports.items()} if isinstance(ports, dict) else {}


async def status(
    conn: AsyncConnection,
    since: datetime,
    until: datetime,
    *,
    assignments: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Accepted datagrams per agent or exporter and interval, drops per reason, protocol
    and port, the NetFlow port assignments and the exporters' losses (counts only)."""
    receptions = (
        await conn.execute(
            select(R)
            .where(_in_range(since, until))
            .order_by(
                R.c.interval_start,
                R.c.device_id,
                R.c.protocol,
                R.c.listen_port.nulls_first(),
                R.c.id,
            )
        )
    ).mappings()
    accepted = []
    ids: set[int] = set()
    mismatch_ports: dict[str, int] = defaultdict(int)
    for r in receptions:
        ids.add(r["device_id"])
        ports = _mismatches(r["attribution_evidence"])
        for port, n in ports.items():
            mismatch_ports[port] += n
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
                "protocol": r["protocol"],
                "source": "sflow" if r["protocol"] == PROTOCOL["sflow"] else "netflow",
                "listen_port": r["listen_port"],
                "attribution": {
                    "method": r["attribution_method"],
                    "origin": r["attribution_origin"],
                },
                "flows": r["flows"],
                "lost_flows": r["lost_flows"],
                "out_of_order": r["out_of_order"],
                "exporter_restarts": r["exporter_restarts"],
                "clock_offset_ms": r["clock_offset_ms"],
                "assignment_mismatch": r["assignment_mismatch"],
                "assignment_mismatch_ports": ports,
            }
        )
    names = await device_names(
        conn, ids | {a["device_id"] for a in assignments or [] if a["device_id"]}
    )
    for item in accepted:
        item["sys_name"] = names.get(item["device_id"])
    drops = [
        {
            "interval_start": start,
            "reason": reason,
            "protocol": protocol or None,
            "listen_port": port,
            "count": count,
        }
        for start, reason, protocol, port, count in (
            await conn.execute(
                select(
                    flow_drops.c.interval_start,
                    flow_drops.c.reason,
                    flow_drops.c.protocol,
                    flow_drops.c.listen_port,
                    flow_drops.c.count,
                )
                .where(flow_drops.c.interval_start >= since, flow_drops.c.interval_start < until)
                .order_by(
                    flow_drops.c.interval_start,
                    flow_drops.c.reason,
                    flow_drops.c.protocol,
                    flow_drops.c.listen_port.nulls_first(),
                )
            )
        )
    ]
    by_reason: dict[str, int] = defaultdict(int)
    by_protocol: dict[str, int] = defaultdict(int)
    by_port: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for d in drops:
        by_reason[d["reason"]] += d["count"]
        if d["protocol"]:
            by_protocol[d["protocol"]] += d["count"]
        if d["listen_port"] is not None:
            by_port[str(d["listen_port"])][d["reason"]] += d["count"]
    for a in assignments or []:
        a["sys_name"] = names.get(a["device_id"]) if a["device_id"] else None
        a["assignment_mismatch"] = mismatch_ports.get(str(a["port"]), 0)
    return {
        "from": since,
        "to": until,
        "accepted": accepted,
        "accepted_total": sum(a["datagrams"] for a in accepted),
        "drops": drops,
        "drops_by_reason": dict(by_reason),
        "drops_by_protocol": dict(by_protocol),
        "drops_by_port": {port: dict(reasons) for port, reasons in by_port.items()},
        "assignments": assignments or [],
        "lost_flows": sum(a["lost_flows"] for a in accepted),
    }

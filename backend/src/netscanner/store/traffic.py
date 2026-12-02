# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Storage of sFlow data (add-sflow-analysis D6, data-provenance delta).

Every aggregate and counter sample is written with its reception record, the
source of sFlow data, in the same transaction: the composite foreign key
``(reception_id, device_id)`` refuses a row without a reception of the same
device. Dropped datagrams are counted per interval and reason only. Nothing
here stores a packet header, a MAC address or a datagram byte.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Any

from sqlalchemy import and_, delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    OTHER_KEY,
    SFLOW_DIMENSIONS,
    SFLOW_ESTIMATE_METHOD,
    device_addresses,
    devices,
    interfaces,
    sflow_counter_samples,
    sflow_drops,
    sflow_receptions,
    snmp_queries,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)

type Address = IPv4Address | IPv6Address
PROTOCOL = "sFlow v5"


@dataclass(frozen=True)
class Estimate:
    """What a set of flow samples stands for (D5)."""

    bytes: int = 0
    frames: int = 0
    samples: int = 0
    variance: float = 0.0
    flows: int = 0  # counted records (add-netflow-v5-input D7); 0 for sampled ones


@dataclass(frozen=True)
class InterfaceAggregate:
    if_index: int
    inbound: Estimate
    outbound: Estimate
    min_rate: int
    max_rate: int
    drops: int = 0
    basis: str = "sampled"  # add-netflow-v5-input D7
    interval_start: datetime | None = None  # the traffic interval (D8); None: the reception's


@dataclass(frozen=True)
class TopAggregate:
    dimension: str
    key: str
    estimate: Estimate
    min_rate: int
    max_rate: int
    basis: str = "sampled"  # add-netflow-v5-input D7
    interval_start: datetime | None = None  # the traffic interval (D8); None: the reception's


@dataclass(frozen=True)
class CounterRecord:
    """The generic interface counters of the last counter sample of an interval."""

    if_index: int
    received_at: datetime
    sequence: int
    if_speed: int
    in_octets: int
    out_octets: int
    in_errors: int = 0
    out_errors: int = 0
    in_discards: int = 0
    out_discards: int = 0
    if_status: int = 0


@dataclass(frozen=True)
class Reception:
    device_id: int
    agent_address: Address
    interval_start: datetime
    interval_seconds: int
    datagrams: int
    first_received_at: datetime
    last_received_at: datetime
    source_address: Address | None = None  # unreliable (D3)
    sequence_gaps: int = 0
    skipped: Mapping[str, int] = field(default_factory=dict)
    key_limit: bool = False


@dataclass(frozen=True)
class IntervalRecord:
    """One agent's interval: its reception record and what refers to it."""

    reception: Reception
    interfaces: tuple[InterfaceAggregate, ...] = ()
    tops: tuple[TopAggregate, ...] = ()
    counters: tuple[CounterRecord, ...] = ()


async def _interface_ids(
    conn: AsyncConnection, device_id: int, if_indexes: Iterable[int]
) -> dict[int, int]:
    wanted = sorted(set(if_indexes))
    if not wanted:
        return {}
    rows = await conn.execute(
        select(interfaces.c.if_index, interfaces.c.id).where(
            interfaces.c.device_id == device_id, interfaces.c.if_index.in_(wanted)
        )
    )
    return {if_index: id_ for if_index, id_ in rows}


async def store_interval(conn: AsyncConnection, record: IntervalRecord) -> int | None:
    """Write one agent's interval; None if that interval was already stored.

    Call inside a transaction: the reception and its rows are written together.
    """
    r = record.reception
    reception_id = await conn.scalar(
        insert(sflow_receptions)
        .values(
            device_id=r.device_id,
            agent_address=str(r.agent_address),
            source_address=str(r.source_address) if r.source_address is not None else None,
            interval_start=r.interval_start,
            interval_seconds=r.interval_seconds,
            datagrams=r.datagrams,
            sequence_gaps=r.sequence_gaps,
            skipped=dict(r.skipped),
            first_received_at=r.first_received_at,
            last_received_at=r.last_received_at,
            key_limit=r.key_limit,
        )
        .on_conflict_do_nothing(constraint="uq_sflow_receptions_device_agent_interval")
        .returning(sflow_receptions.c.id)
    )
    if reception_id is None:
        return None
    ids = await _interface_ids(
        conn,
        r.device_id,
        [a.if_index for a in record.interfaces] + [c.if_index for c in record.counters],
    )
    base = {"reception_id": reception_id, "device_id": r.device_id}
    if record.interfaces:
        await conn.execute(
            insert(traffic_interface_aggregates),
            [
                {
                    **base,
                    "if_index": a.if_index,
                    "interface_id": ids.get(a.if_index),
                    "in_bytes": a.inbound.bytes,
                    "in_frames": a.inbound.frames,
                    "in_samples": a.inbound.samples,
                    "in_variance": a.inbound.variance,
                    "out_bytes": a.outbound.bytes,
                    "out_frames": a.outbound.frames,
                    "out_samples": a.outbound.samples,
                    "out_variance": a.outbound.variance,
                    "min_rate": a.min_rate,
                    "max_rate": a.max_rate,
                    "drops": a.drops,
                    "origin": "inferred",
                    "method": SFLOW_ESTIMATE_METHOD,
                }
                for a in record.interfaces
            ],
        )
    if record.tops:
        await conn.execute(
            insert(traffic_top_aggregates),
            [
                {
                    **base,
                    "dimension": t.dimension,
                    "key": t.key,
                    "bytes": t.estimate.bytes,
                    "frames": t.estimate.frames,
                    "samples": t.estimate.samples,
                    "variance": t.estimate.variance,
                    "min_rate": t.min_rate,
                    "max_rate": t.max_rate,
                    "origin": "inferred",
                    "method": SFLOW_ESTIMATE_METHOD,
                }
                for t in record.tops
            ],
        )
    if record.counters:
        await conn.execute(
            insert(sflow_counter_samples),
            [
                {
                    **base,
                    "if_index": c.if_index,
                    "interface_id": ids.get(c.if_index),
                    "received_at": c.received_at,
                    "sequence": c.sequence,
                    "if_speed": c.if_speed,
                    "in_octets": c.in_octets,
                    "out_octets": c.out_octets,
                    "in_errors": c.in_errors,
                    "out_errors": c.out_errors,
                    "in_discards": c.in_discards,
                    "out_discards": c.out_discards,
                    "if_status": c.if_status,
                    "origin": "observed",
                }
                for c in record.counters
            ],
        )
    return reception_id


async def record_drops(
    conn: AsyncConnection,
    interval_start: datetime,
    interval_seconds: int,
    counts: Mapping[tuple[str, str], int],
) -> None:
    """Add drop counts of one interval per (reason, protocol).

    The protocol is a label for ``other_protocol`` and '' for every other reason.
    """
    for (reason, protocol), count in sorted(counts.items()):
        if count <= 0:
            continue
        stmt = insert(sflow_drops).values(
            interval_start=interval_start,
            interval_seconds=interval_seconds,
            reason=reason,
            protocol=protocol,
            count=count,
        )
        await conn.execute(
            stmt.on_conflict_do_update(
                constraint="uq_sflow_drops_interval_reason_protocol",
                set_={"count": sflow_drops.c.count + stmt.excluded.count},
            )
        )


async def _delete_batches(conn: AsyncConnection, table: Any, condition: Any, batch: int) -> int:
    total = 0
    while True:
        ids = select(table.c.id).where(condition).limit(batch).scalar_subquery()
        result = await conn.execute(delete(table).where(table.c.id.in_(ids)))
        total += result.rowcount or 0
        if not result.rowcount or result.rowcount < batch:
            return total


async def apply_retention(
    conn: AsyncConnection, now: datetime, retention: timedelta, batch: int = 1000
) -> dict[str, int]:
    """Delete receptions (with their aggregates and counter samples) and drop counts
    of intervals that started before the limit. Inventory tables are never touched."""
    limit = now - retention
    return {
        "receptions": await _delete_batches(
            conn, sflow_receptions, sflow_receptions.c.interval_start < limit, batch
        ),
        "drops": await _delete_batches(
            conn, sflow_drops, sflow_drops.c.interval_start < limit, batch
        ),
    }


# --- Provenance reads (data-provenance delta) ---------------------------------


def _reception(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": row["reception_id"],
        "interval_start": row["interval_start"],
        "interval_seconds": row["interval_seconds"],
        "agent_address": str(row["agent_address"]),
        "source_address": (
            {"value": str(row["source_address"]), "reliable": False}
            if row["source_address"] is not None
            else None
        ),
        "datagrams": row["datagrams"],
        "sequence_gaps": row["sequence_gaps"],
        "first_received_at": row["first_received_at"],
        "last_received_at": row["last_received_at"],
    }


_RECEPTION_COLUMNS = (
    sflow_receptions.c.interval_start,
    sflow_receptions.c.interval_seconds,
    sflow_receptions.c.agent_address,
    sflow_receptions.c.source_address,
    sflow_receptions.c.datagrams,
    sflow_receptions.c.sequence_gaps,
    sflow_receptions.c.first_received_at,
    sflow_receptions.c.last_received_at,
)


async def read_counter_samples(conn: AsyncConnection, device_id: int) -> list[dict[str, Any]]:
    """The stored counter samples of a device, each with its source (oldest first)."""
    c = sflow_counter_samples
    rows = await conn.execute(
        select(c, devices.c.sys_name, *_RECEPTION_COLUMNS)
        .join(sflow_receptions, sflow_receptions.c.id == c.c.reception_id)
        .join(devices, devices.c.id == c.c.device_id)
        .where(c.c.device_id == device_id)
        .order_by(c.c.received_at, c.c.id)
    )
    out = []
    for row in rows.mappings():
        out.append(
            {
                "device_id": row["device_id"],
                "sys_name": row["sys_name"],
                "protocol": PROTOCOL,
                "reception": _reception(row),
                "if_index": row["if_index"],
                "interface_id": row["interface_id"],
                "received_at": row["received_at"],
                "in_octets": int(row["in_octets"]),
                "out_octets": int(row["out_octets"]),
                "origin": row["origin"],
            }
        )
    return out


async def trace_top(conn: AsyncConnection, top_id: int) -> dict[str, Any] | None:
    """One top aggregate with its device and reception record (RF-28)."""
    t = traffic_top_aggregates
    row = (
        (
            await conn.execute(
                select(t, devices.c.sys_name, *_RECEPTION_COLUMNS)
                .join(sflow_receptions, sflow_receptions.c.id == t.c.reception_id)
                .join(devices, devices.c.id == t.c.device_id)
                .where(t.c.id == top_id)
            )
        )
        .mappings()
        .first()
    )
    if row is None:
        return None
    return {
        "device_id": row["device_id"],
        "sys_name": row["sys_name"],
        "protocol": PROTOCOL,
        "dimension": row["dimension"],
        "key": row["key"],
        "bytes": row["bytes"],
        "samples": row["samples"],
        "origin": row["origin"],
        "method": row["method"],
        "reception": _reception(row),
    }


# --- Agent addresses (D3) ------------------------------------------------------


@dataclass(frozen=True)
class AddressRow:
    """An address the inventory holds for a device, with the run that last saw it."""

    address: Address
    device_id: int
    source: str  # management or address_table
    run_id: int


async def agent_address_rows(conn: AsyncConnection) -> list[AddressRow]:
    d = device_addresses
    rows = await conn.execute(
        select(d.c.address, d.c.device_id, d.c.source, snmp_queries.c.run_id).join(
            snmp_queries, snmp_queries.c.id == d.c.last_query_id
        )
    )
    return [
        AddressRow(address, device_id, source, run_id)
        for address, device_id, source, run_id in rows
    ]


# --- Reading helpers shared with netscanner.traffic -----------------------------


def interval_condition(since: datetime, until: datetime) -> Any:
    return and_(
        sflow_receptions.c.interval_start >= since, sflow_receptions.c.interval_start < until
    )


async def count_rows(conn: AsyncConnection, table: Any) -> int:
    return int(await conn.scalar(select(func.count()).select_from(table)) or 0)


__all__ = [
    "OTHER_KEY",
    "PROTOCOL",
    "SFLOW_DIMENSIONS",
    "AddressRow",
    "CounterRecord",
    "Estimate",
    "InterfaceAggregate",
    "IntervalRecord",
    "Reception",
    "TopAggregate",
    "agent_address_rows",
    "apply_retention",
    "count_rows",
    "read_counter_samples",
    "record_drops",
    "store_interval",
    "trace_top",
]

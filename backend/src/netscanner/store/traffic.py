# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Storage of flow data (add-sflow-analysis D6, add-netflow-v5-input D4-D8).

Every aggregate and counter sample is written with its reception record, the
source of sFlow and NetFlow data, in the same transaction: the composite
foreign key ``(reception_id, device_id)`` refuses a row without a reception of
the same device. A NetFlow reception carries its inferred attribution and
its evidence, or it is refused. Each aggregate row has one basis, whose origin
and method follow from the protocol (``FLOW_VALUE_METHODS``). Dropped
datagrams are counted per interval, reason, protocol and listen port only.
Nothing here stores a packet header, a MAC address or a datagram byte.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy import and_, delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    FLOW_VALUE_METHODS,
    NETFLOW_ATTRIBUTIONS,
    OTHER_KEY,
    SFLOW_ATTRIBUTION,
    SFLOW_DIMENSIONS,
    device_addresses,
    devices,
    flow_drops,
    flow_receptions,
    interfaces,
    sflow_counter_samples,
    snmp_queries,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)

type Address = IPv4Address | IPv6Address
PROTOCOL = "sFlow v5"
PROTOCOL_NAMES = {"sflow/5": "sFlow v5", "netflow/5": "NetFlow v5"}
# (reason, protocol) as sFlow has always counted it, or with the listen port.
type DropKey = tuple[str, str] | tuple[str, str, int]


@dataclass(frozen=True)
class Estimate:
    """What a set of flow samples stands for (D5)."""

    bytes: int = 0
    frames: int = 0
    samples: int = 0
    variance: float = 0.0
    flows: int = 0  # counted records (add-netflow-v5-input D7); 0 for sampled ones
    apportioned: bool = False  # holds parts of sampled flows spread over intervals (D8)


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
    # add-netflow-v5-input D5, D10: agent_address is the exporter address of a
    # NetFlow reception, the address the device was attributed by.
    protocol: str = "sflow/5"
    listen_port: int | None = None
    attribution_method: str = SFLOW_ATTRIBUTION
    attribution_evidence: Mapping[str, Any] = field(default_factory=dict)
    flows: int = 0
    lost_flows: int = 0
    out_of_order: int = 0
    exporter_restarts: int = 0
    clock_offset_ms: int | None = None
    assignment_mismatch: int = 0

    @property
    def attribution_origin(self) -> str:
        return "observed" if self.attribution_method == SFLOW_ATTRIBUTION else "inferred"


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


class AddressMatch(BaseModel):
    """The inventory address row an attribution matched (add-netflow-v5-input D5)."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    device_id: int = Field(ge=1)
    source: Literal["management", "address_table"]
    run_id: int = Field(ge=1)


class AttributionEvidence(BaseModel):
    """Why a NetFlow reception belongs to its device: port, address and the row it matched."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    listen_port: int = Field(ge=1, le=65535)
    address: str = Field(max_length=45)
    matched: AddressMatch


class StoreError(ValueError):
    """A record the store refuses; nothing of it is written."""


class SflowEvidence(BaseModel):
    """sFlow datagrams that arrived on ports assigned to another device, per port."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    assignment_mismatch_ports: dict[int, int] = Field(default_factory=dict, max_length=64)


def _attribution(r: Reception) -> dict[str, Any]:
    if r.protocol == "sflow/5":
        if r.attribution_method != SFLOW_ATTRIBUTION or r.listen_port is not None:
            raise StoreError("an sFlow reception is attributed by its agent address")
        if not r.attribution_evidence:
            return {}
        try:
            mismatches = SflowEvidence.model_validate(dict(r.attribution_evidence))
        except ValidationError:
            raise StoreError("an sFlow reception holds only its mismatched ports") from None
        ports = mismatches.assignment_mismatch_ports
        if any(not 1 <= p <= 65535 or n < 1 for p, n in ports.items()):
            raise StoreError("an sFlow reception holds only its mismatched ports")
        if sum(ports.values()) != r.assignment_mismatch:
            raise StoreError("the mismatched ports do not add up to the mismatches")
        return {"assignment_mismatch_ports": {str(p): n for p, n in sorted(ports.items())}}
    if r.protocol != "netflow/5" or r.attribution_method not in NETFLOW_ATTRIBUTIONS:
        raise StoreError("a NetFlow reception needs a NetFlow attribution method")
    try:
        evidence = AttributionEvidence.model_validate(dict(r.attribution_evidence))
    except ValidationError:
        raise StoreError("a NetFlow reception needs its attribution evidence") from None
    if evidence.listen_port != r.listen_port or evidence.matched.device_id != r.device_id:
        raise StoreError("the attribution evidence does not match its reception")
    return evidence.model_dump()


def _value_provenance(protocol: str, basis: str) -> tuple[str, str]:
    try:
        return FLOW_VALUE_METHODS[(protocol, basis)]
    except KeyError:
        raise StoreError(f"no {basis} values for {protocol}") from None


def _traffic_interval(row: Any, reception: Reception) -> datetime | None:
    """NULL when the row belongs to its reception's own interval (D8)."""
    start = row.interval_start
    if start is None or start == reception.interval_start:
        return None
    if start > reception.interval_start:
        raise StoreError("a traffic interval cannot be later than its reception")
    return start


async def store_interval(conn: AsyncConnection, record: IntervalRecord) -> int | None:
    """Write one reception's interval; None if that interval was already stored.

    Call inside a transaction: the reception and its rows are written together.
    Raises StoreError, before writing anything, for a record that breaks the
    provenance rules.
    """
    r = record.reception
    evidence = _attribution(r)
    provenance = {
        (a.basis): _value_provenance(r.protocol, a.basis)
        for a in (*record.interfaces, *record.tops)
    }
    reception_id = await conn.scalar(
        insert(flow_receptions)
        .values(
            device_id=r.device_id,
            protocol=r.protocol,
            exporter_address=str(r.agent_address),
            listen_port=r.listen_port,
            source_address=str(r.source_address) if r.source_address is not None else None,
            interval_start=r.interval_start,
            interval_seconds=r.interval_seconds,
            datagrams=r.datagrams,
            sequence_gaps=r.sequence_gaps,
            skipped=dict(r.skipped),
            first_received_at=r.first_received_at,
            last_received_at=r.last_received_at,
            key_limit=r.key_limit,
            attribution_method=r.attribution_method,
            attribution_origin=r.attribution_origin,
            attribution_evidence=evidence,
            flows=r.flows,
            lost_flows=r.lost_flows,
            out_of_order=r.out_of_order,
            exporter_restarts=r.exporter_restarts,
            clock_offset_ms=r.clock_offset_ms,
            assignment_mismatch=r.assignment_mismatch,
        )
        .on_conflict_do_nothing(constraint="uq_flow_receptions_reception_key")
        .returning(flow_receptions.c.id)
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
                    "interval_start": _traffic_interval(a, r),
                    "basis": a.basis,
                    "if_index": a.if_index,
                    "interface_id": ids.get(a.if_index),
                    "in_bytes": a.inbound.bytes,
                    "in_frames": a.inbound.frames,
                    "in_samples": a.inbound.samples,
                    "in_variance": a.inbound.variance,
                    "in_flows": a.inbound.flows,
                    "out_bytes": a.outbound.bytes,
                    "out_frames": a.outbound.frames,
                    "out_samples": a.outbound.samples,
                    "out_variance": a.outbound.variance,
                    "out_flows": a.outbound.flows,
                    "min_rate": a.min_rate,
                    "max_rate": a.max_rate,
                    "drops": a.drops,
                    "apportioned": a.inbound.apportioned or a.outbound.apportioned,
                    "origin": provenance[a.basis][0],
                    "method": provenance[a.basis][1],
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
                    "interval_start": _traffic_interval(t, r),
                    "basis": t.basis,
                    "dimension": t.dimension,
                    "key": t.key,
                    "bytes": t.estimate.bytes,
                    "frames": t.estimate.frames,
                    "samples": t.estimate.samples,
                    "variance": t.estimate.variance,
                    "flows": t.estimate.flows,
                    "min_rate": t.min_rate,
                    "max_rate": t.max_rate,
                    "apportioned": t.estimate.apportioned,
                    "origin": provenance[t.basis][0],
                    "method": provenance[t.basis][1],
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
    counts: Mapping[DropKey, int],
) -> None:
    """Add drop counts of one interval per (reason, protocol[, listen port]).

    The protocol is a label for ``other_protocol``, ``netflow/5`` for NetFlow
    drops, and '' for sFlow ones; only NetFlow drops carry the listen port.
    """
    for key, count in sorted(counts.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2:])):
        if count <= 0:
            continue
        reason, protocol = key[0], key[1]
        port = key[2] if len(key) == 3 else None
        stmt = insert(flow_drops).values(
            interval_start=interval_start,
            interval_seconds=interval_seconds,
            reason=reason,
            protocol=protocol,
            listen_port=port,
            count=count,
        )
        await conn.execute(
            stmt.on_conflict_do_update(
                constraint="uq_flow_drops_interval_reason_protocol",
                set_={"count": flow_drops.c.count + stmt.excluded.count},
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
            conn, flow_receptions, flow_receptions.c.interval_start < limit, batch
        ),
        "drops": await _delete_batches(
            conn, flow_drops, flow_drops.c.interval_start < limit, batch
        ),
    }


# --- Provenance reads (data-provenance delta) ---------------------------------


def _reception(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": row["reception_id"],
        "protocol": row["protocol"],
        "interval_start": row["reception_interval_start"],
        "interval_seconds": row["interval_seconds"],
        "agent_address": str(row["exporter_address"]),
        "listen_port": row["listen_port"],
        "attribution": {
            "method": row["attribution_method"],
            "origin": row["attribution_origin"],
            "evidence": row["attribution_evidence"],
        },
        "source_address": (
            {"value": str(row["source_address"]), "reliable": False}
            if row["source_address"] is not None
            else None
        ),
        "datagrams": row["datagrams"],
        "sequence_gaps": row["sequence_gaps"],
        "lost_flows": row["lost_flows"],
        "first_received_at": row["first_received_at"],
        "last_received_at": row["last_received_at"],
    }


R = flow_receptions
_RECEPTION_COLUMNS = (
    R.c.protocol,
    R.c.interval_start.label("reception_interval_start"),
    R.c.interval_seconds,
    R.c.exporter_address,
    R.c.listen_port,
    R.c.attribution_method,
    R.c.attribution_origin,
    R.c.attribution_evidence,
    R.c.source_address,
    R.c.datagrams,
    R.c.sequence_gaps,
    R.c.lost_flows,
    R.c.first_received_at,
    R.c.last_received_at,
)


async def read_counter_samples(conn: AsyncConnection, device_id: int) -> list[dict[str, Any]]:
    """The stored counter samples of a device, each with its source (oldest first)."""
    c = sflow_counter_samples
    rows = await conn.execute(
        select(c, devices.c.sys_name, *_RECEPTION_COLUMNS)
        .join(R, R.c.id == c.c.reception_id)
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
                .join(R, R.c.id == t.c.reception_id)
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
        "protocol": PROTOCOL_NAMES[row["protocol"]],
        "interval_start": row["interval_start"] or row["reception_interval_start"],
        "basis": row["basis"],
        "dimension": row["dimension"],
        "key": row["key"],
        "bytes": row["bytes"],
        "samples": row["samples"],
        "flows": row["flows"],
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
    return and_(R.c.interval_start >= since, R.c.interval_start < until)


async def count_rows(conn: AsyncConnection, table: Any) -> int:
    return int(await conn.scalar(select(func.count()).select_from(table)) or 0)


__all__ = [
    "OTHER_KEY",
    "PROTOCOL",
    "PROTOCOL_NAMES",
    "SFLOW_DIMENSIONS",
    "AddressRow",
    "AttributionEvidence",
    "CounterRecord",
    "DropKey",
    "Estimate",
    "InterfaceAggregate",
    "IntervalRecord",
    "Reception",
    "StoreError",
    "TopAggregate",
    "agent_address_rows",
    "apply_retention",
    "count_rows",
    "read_counter_samples",
    "record_drops",
    "store_interval",
    "trace_top",
]

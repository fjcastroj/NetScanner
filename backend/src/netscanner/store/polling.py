# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Storage of interface polling (add-interface-polling D1, D3, D5, D6).

Polling reads the inventory to build its parameters and writes only its own
tables: ``interface_samples`` and the counter width of a selection. It never
writes to an inventory table, so presence, staleness and the latest complete
query of the inventory are not affected (D4).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import and_, delete, insert, select, update
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.errors import StoreError
from netscanner.store.models import (
    COUNTER32_MAX,
    COUNTER64_MAX,
    agent_restarts,
    collection_runs,
    device_addresses,
    discovery_settings,
    interface_samples,
    interfaces,
    monitored_interfaces,
    run_devices,
    snmp_credentials,
    snmp_queries,
)
from netscanner.store.observations import StoreResult
from netscanner.store.runs import PolledDevice, PolledInterface, add_rejected, get_query

POLLING_QUERIES = ("NETSCANNER::ifCounters64", "NETSCANNER::ifCounters32")
SampleStatus = Literal["ok", "partial", "not_available"]
COUNTERS = ("in_octets", "out_octets", "in_errors", "out_errors", "in_discards", "out_discards")
VALUES = (*COUNTERS, "oper_status", "discontinuity_time")


# --- Parameters of a cycle (D6) -------------------------------------------------------------


async def polling_targets(conn: AsyncConnection) -> list[PolledDevice]:
    """The active selections, grouped by device, with what the inventory holds now.

    For each interface: its selection, the selection's width, the speed, type
    and names, and the query that last confirmed the speed. For each device:
    its latest address with source ``management``, or None.
    """
    rows = (
        await conn.execute(
            select(
                monitored_interfaces.c.id.label("selection_id"),
                monitored_interfaces.c.counter_width,
                interfaces.c.id.label("interface_id"),
                interfaces.c.device_id,
                interfaces.c.if_index,
                interfaces.c.if_name,
                interfaces.c.if_descr,
                interfaces.c.if_type,
                interfaces.c.speed_bps,
                interfaces.c.speed_last_query_id,
            )
            .join(interfaces, interfaces.c.id == monitored_interfaces.c.interface_id)
            .where(monitored_interfaces.c.ended_at.is_(None))
            .order_by(interfaces.c.device_id, interfaces.c.if_index)
        )
    ).all()
    devices: dict[int, list[PolledInterface]] = {}
    for r in rows:
        devices.setdefault(r.device_id, []).append(
            PolledInterface(
                interface_id=r.interface_id,
                selection_id=r.selection_id,
                if_index=r.if_index,
                counter_width=r.counter_width,
                speed_bps=r.speed_bps,
                if_type=r.if_type,
                speed_query_id=r.speed_last_query_id if r.speed_bps is not None else None,
                if_name=r.if_name,
                if_descr=r.if_descr,
            )
        )
    found = []
    for device_id, selected in devices.items():
        address = await conn.scalar(
            select(device_addresses.c.address)
            .where(
                device_addresses.c.device_id == device_id,
                device_addresses.c.source == "management",
            )
            .order_by(device_addresses.c.last_seen_at.desc(), device_addresses.c.id.desc())
            .limit(1)
        )
        found.append(PolledDevice(device_id=device_id, target_address=address, interfaces=selected))
    return found


async def current_scope(conn: AsyncConnection) -> dict[str, Any]:
    """Allowed and excluded ranges of the current settings and the active credential id."""
    row = (
        await conn.execute(
            select(discovery_settings.c.allowed_ranges, discovery_settings.c.exclusions).where(
                discovery_settings.c.id == 1
            )
        )
    ).first()
    credential_id = await conn.scalar(
        select(snmp_credentials.c.id).where(snmp_credentials.c.active)
    )
    return {
        "allowed_ranges": [str(n) for n in (row.allowed_ranges if row else [])],
        "exclusions": [str(n) for n in (row.exclusions if row else [])],
        "credential_id": credential_id,
    }


# --- Samples (D5) ----------------------------------------------------------------------------


class SampleRow(BaseModel):
    """One sample before it is stored; values out of their SNMP type's range reject it."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    interface_id: int = Field(gt=0)
    selection_id: int = Field(gt=0)
    sampled_at: AwareDatetime
    sys_uptime: int | None = Field(default=None, ge=0, le=COUNTER32_MAX)
    counter_width: Literal[32, 64]
    in_octets: int | None = Field(default=None, ge=0, le=COUNTER64_MAX)
    out_octets: int | None = Field(default=None, ge=0, le=COUNTER64_MAX)
    in_errors: int | None = Field(default=None, ge=0, le=COUNTER32_MAX)
    out_errors: int | None = Field(default=None, ge=0, le=COUNTER32_MAX)
    in_discards: int | None = Field(default=None, ge=0, le=COUNTER32_MAX)
    out_discards: int | None = Field(default=None, ge=0, le=COUNTER32_MAX)
    oper_status: int | None = Field(default=None, ge=1, le=7)
    discontinuity_time: int | None = Field(default=None, ge=0, le=COUNTER32_MAX)
    speed_bps: int | None = Field(default=None, ge=0)
    if_type: int | None = None
    speed_query_id: int | None = Field(default=None, gt=0)
    status: SampleStatus

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.counter_width == 32:
            for name in ("in_octets", "out_octets"):
                value = getattr(self, name)
                if value is not None and value > COUNTER32_MAX:
                    raise ValueError(f"{name} out of the Counter32 range")
        present = [getattr(self, n) is not None for n in VALUES]
        if self.status == "ok" and not all(present):
            raise ValueError("an ok sample has every value")
        if self.status == "not_available" and any(getattr(self, n) is not None for n in COUNTERS):
            raise ValueError("a not_available sample has no counter")
        return self


def sample_status(values: dict[str, Any]) -> SampleStatus:
    """``ok``: every object answered; ``not_available``: no counter answered (D5)."""
    if all(values.get(n) is not None for n in VALUES):
        return "ok"
    if all(values.get(n) is None for n in COUNTERS):
        return "not_available"
    return "partial"


async def store_samples(
    conn: AsyncConnection, query_id: int, run_id: int, device_id: int, rows: list[dict[str, Any]]
) -> StoreResult:
    """Store the samples of one polling query; invalid ones are rejected and counted.

    The query must belong to this run and this device: otherwise nothing is
    written (the composite foreign keys enforce the same rule).
    """
    q = await get_query(conn, query_id)
    if q.run_id != run_id or q.device_id != device_id:
        raise StoreError("a sample must belong to the run and the device of its query")
    if q.mib_object not in POLLING_QUERIES:
        raise StoreError("samples come only from polling queries")
    valid: list[SampleRow] = []
    rejected = 0
    for row in rows:
        try:
            valid.append(SampleRow.model_validate(row))
        except ValidationError:
            rejected += 1  # the raw value is not stored nor logged
    if rejected:
        await add_rejected(conn, query_id, rejected)
    if valid:
        await conn.execute(
            insert(interface_samples),
            [
                {**s.model_dump(), "run_id": run_id, "query_id": query_id, "device_id": device_id}
                for s in valid
            ],
        )
    return StoreResult(stored=len(valid), rejected=rejected)


async def set_counter_width(conn: AsyncConnection, selection_id: int, width: int) -> bool:
    """Save the width that answered, once, on a selection still active (D3).

    One conditional update on the selection id frozen in the cycle: a
    selection ended meanwhile keeps no width, and a selection created
    meanwhile has another id, so it is never touched.
    """
    result = await conn.execute(
        update(monitored_interfaces)
        .where(
            monitored_interfaces.c.id == selection_id,
            monitored_interfaces.c.ended_at.is_(None),
            monitored_interfaces.c.counter_width.is_(None),
        )
        .values(counter_width=width)
    )
    return result.rowcount == 1


async def select_interface_row(conn: AsyncConnection, interface_id: int, now: datetime) -> int:
    """A new selection of an interface (used by tests until the API exists)."""
    device_id = await conn.scalar(
        select(interfaces.c.device_id).where(interfaces.c.id == interface_id)
    )
    if device_id is None:
        raise StoreError(f"unknown interface {interface_id}")
    return await conn.scalar(
        insert(monitored_interfaces)
        .values(interface_id=interface_id, device_id=device_id, selected_at=now)
        .returning(monitored_interfaces.c.id)
    )


async def end_selection(conn: AsyncConnection, selection_id: int, now: datetime) -> None:
    await conn.execute(
        update(monitored_interfaces)
        .where(monitored_interfaces.c.id == selection_id, monitored_interfaces.c.ended_at.is_(None))
        .values(ended_at=now)
    )


# --- Agent restarts (D9) --------------------------------------------------------------------


async def previous_uptime(
    conn: AsyncConnection, device_id: int, run_id: int
) -> tuple[datetime, int] | None:
    """The device's latest sample with an uptime from an earlier run, if any."""
    row = (
        await conn.execute(
            select(interface_samples.c.sampled_at, interface_samples.c.sys_uptime)
            .where(
                interface_samples.c.device_id == device_id,
                interface_samples.c.run_id != run_id,
                interface_samples.c.sys_uptime.is_not(None),
            )
            .order_by(interface_samples.c.sampled_at.desc(), interface_samples.c.id.desc())
            .limit(1)
        )
    ).first()
    return None if row is None else (row.sampled_at, row.sys_uptime)


async def record_restart(
    conn: AsyncConnection, device_id: int, detected_at: datetime, run_id: int, query_id: int
) -> int:
    """A restart, with the names the inventory holds now for every actively
    selected interface of the device (D9)."""
    copied = [
        {"interface_id": r.id, "if_index": r.if_index, "if_name": r.if_name, "if_descr": r.if_descr}
        for r in await conn.execute(
            select(
                interfaces.c.id, interfaces.c.if_index, interfaces.c.if_name, interfaces.c.if_descr
            )
            .join(monitored_interfaces, monitored_interfaces.c.interface_id == interfaces.c.id)
            .where(interfaces.c.device_id == device_id, monitored_interfaces.c.ended_at.is_(None))
            .order_by(interfaces.c.if_index)
        )
    ]
    return await conn.scalar(
        insert(agent_restarts)
        .values(
            device_id=device_id,
            detected_at=detected_at,
            run_id=run_id,
            query_id=query_id,
            interfaces=copied,
        )
        .returning(agent_restarts.c.id)
    )


def _complete(query: Any) -> bool:
    return query.outcome in ("ok", "empty") and query.rejected_count == 0


async def _latest_query(
    conn: AsyncConnection, run_id: int, device_id: int, mib_object: str, after: datetime
) -> Any:
    return (
        await conn.execute(
            select(snmp_queries.c.id, snmp_queries.c.outcome, snmp_queries.c.rejected_count)
            .where(
                snmp_queries.c.run_id == run_id,
                snmp_queries.c.device_id == device_id,
                snmp_queries.c.mib_object == mib_object,
                snmp_queries.c.started_at > after,
            )
            .order_by(snmp_queries.c.started_at.desc(), snmp_queries.c.id.desc())
            .limit(1)
        )
    ).first()


async def check_restarts(conn: AsyncConnection, run_id: int, now: datetime) -> list[int]:
    """Check the unverified restarts of the devices a discovery run reached (D9).

    A restart is checked only when the run has, after the restart, a complete
    IF-MIB::ifTable query of the device, and a complete IF-MIB::ifXTable query
    too unless the device has no ifXTable (not_available, or empty). For each
    copied interface the result is "same" when the interface is present in
    those complete queries with the same ifDescr (and ifName when the device
    has ifXTable), "changed" otherwise. Returns the restarts checked.
    """
    devices = {
        r.device_id
        for r in await conn.execute(
            select(run_devices.c.device_id).where(
                run_devices.c.run_id == run_id, run_devices.c.device_id.is_not(None)
            )
        )
    }
    if not devices:
        return []
    pending = (
        await conn.execute(
            select(agent_restarts)
            .where(agent_restarts.c.device_id.in_(devices), agent_restarts.c.checked_at.is_(None))
            .order_by(agent_restarts.c.id)
        )
    ).all()
    checked = []
    for restart in pending:
        if_table = await _latest_query(
            conn, run_id, restart.device_id, "IF-MIB::ifTable", restart.detected_at
        )
        if_xtable = await _latest_query(
            conn, run_id, restart.device_id, "IF-MIB::ifXTable", restart.detected_at
        )
        if if_table is None or not _complete(if_table) or if_xtable is None:
            continue
        if if_xtable.outcome in ("not_available", "empty"):
            has_x = False  # the device has no ifXTable: checked with ifTable alone
        elif _complete(if_xtable):
            has_x = True
        else:
            continue  # a partial or failed ifXTable walk: not checked
        results = {}
        for copy in restart.interfaces:
            row = (
                await conn.execute(
                    select(interfaces).where(
                        interfaces.c.device_id == restart.device_id,
                        interfaces.c.if_index == copy["if_index"],
                    )
                )
            ).first()
            present = row is not None and row.base_last_complete_query_id == if_table.id
            if has_x:
                present = present and row.ext_last_complete_query_id == if_xtable.id
            same = (
                present
                and row.if_descr == copy["if_descr"]
                and (not has_x or row.if_name == copy["if_name"])
            )
            results[str(copy["interface_id"])] = "same" if same else "changed"
        await conn.execute(
            update(agent_restarts)
            .where(agent_restarts.c.id == restart.id)
            .values(
                checked_at=now,
                if_table_query_id=if_table.id,
                if_xtable_query_id=if_xtable.id if has_x else None,
                results=results,
            )
        )
        checked.append(restart.id)
    return checked


async def device_restarts(conn: AsyncConnection, device_id: int) -> list[dict[str, Any]]:
    rows = await conn.execute(
        select(
            agent_restarts.c.id,
            agent_restarts.c.detected_at,
            agent_restarts.c.interfaces,
            agent_restarts.c.results,
        )
        .where(agent_restarts.c.device_id == device_id)
        .order_by(agent_restarts.c.detected_at)
    )
    return [dict(r._mapping) for r in rows]


async def interface_samples_of(
    conn: AsyncConnection, interface_id: int, since: datetime, until: datetime
) -> list[dict[str, Any]]:
    rows = await conn.execute(
        select(interface_samples)
        .where(
            interface_samples.c.interface_id == interface_id,
            interface_samples.c.sampled_at >= since,
            interface_samples.c.sampled_at <= until,
        )
        .order_by(interface_samples.c.sampled_at, interface_samples.c.id)
    )
    return [dict(r._mapping) for r in rows]


# --- Overruns (D2) and retention (D13) --------------------------------------------------------


async def consecutive_overruns(conn: AsyncConnection) -> int:
    """Consecutive late cycles, as the latest finished polling cycle recorded them."""
    summary = await conn.scalar(
        select(collection_runs.c.summary)
        .where(
            collection_runs.c.kind == "polling",
            collection_runs.c.status.in_(("completed", "failed")),
        )
        .order_by(collection_runs.c.started_at.desc(), collection_runs.c.id.desc())
        .limit(1)
    )
    return int((summary or {}).get("consecutive_overruns", 0))


async def _delete_in_batches(conn: AsyncConnection, table: Any, condition: Any, batch: int) -> int:
    total = 0
    while True:
        ids = select(table.c.id).where(condition).limit(batch).scalar_subquery()
        deleted = (await conn.execute(delete(table).where(table.c.id.in_(ids)))).rowcount
        total += deleted
        if deleted < batch:
            return total


async def apply_retention(
    conn: AsyncConnection, now: datetime, retention: timedelta, batch: int = 1000
) -> dict[str, int]:
    """Delete, in batches and in this order, old samples, old verified restarts,
    then the queries and polling runs finished before the limit (D13).

    A polling run referenced by an unverified restart is kept with its queries.
    Discovery runs, their queries and every inventory table are never touched.
    """
    limit = now - retention
    counts = {
        "samples": await _delete_in_batches(
            conn, interface_samples, interface_samples.c.sampled_at < limit, batch
        ),
        "restarts": await _delete_in_batches(
            conn,
            agent_restarts,
            and_(agent_restarts.c.checked_at.is_not(None), agent_restarts.c.detected_at < limit),
            batch,
        ),
    }
    protected = select(agent_restarts.c.run_id).where(agent_restarts.c.checked_at.is_(None))
    old_runs = select(collection_runs.c.id).where(
        collection_runs.c.kind == "polling",
        collection_runs.c.finished_at < limit,
        collection_runs.c.id.not_in(protected),
    )
    counts["queries"] = await _delete_in_batches(
        conn, snmp_queries, snmp_queries.c.run_id.in_(old_runs), batch
    )
    counts["runs"] = await _delete_in_batches(
        conn, collection_runs, collection_runs.c.id.in_(old_runs), batch
    )
    return counts


__all__ = [
    "SampleRow",
    "apply_retention",
    "check_restarts",
    "consecutive_overruns",
    "current_scope",
    "device_restarts",
    "end_selection",
    "interface_samples_of",
    "polling_targets",
    "previous_uptime",
    "record_restart",
    "sample_status",
    "select_interface_row",
    "set_counter_width",
    "store_samples",
]

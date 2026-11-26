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

from datetime import datetime
from typing import Any, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.errors import StoreError
from netscanner.store.models import (
    COUNTER32_MAX,
    COUNTER64_MAX,
    device_addresses,
    discovery_settings,
    interface_samples,
    interfaces,
    monitored_interfaces,
    snmp_credentials,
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


__all__ = [
    "SampleRow",
    "current_scope",
    "end_selection",
    "polling_targets",
    "sample_status",
    "select_interface_row",
    "set_counter_width",
    "store_samples",
]

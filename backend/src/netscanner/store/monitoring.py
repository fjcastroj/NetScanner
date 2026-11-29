# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Selection writes and reads for the interface monitoring API (design D10)."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from datetime import datetime
from typing import Any, Literal

from sqlalchemy import func, insert, literal, select, true, tuple_
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    collection_runs,
    devices,
    interface_samples,
    interfaces,
    monitored_interfaces,
    snmp_queries,
)
from netscanner.store.polling import POLLING_QUERIES, end_selection

MONITORING_SELECTION_LOCK = 0x4E53504F4C4C
SelectionResult = Literal["ok", "not_found", "monitor_limit"]
SeriesPosition = tuple[datetime, Literal[0, 1], int]
SAMPLE = 0
QUERY_GAP = 1


async def interface_device(conn: AsyncConnection, interface_id: int) -> int | None:
    return await conn.scalar(select(interfaces.c.device_id).where(interfaces.c.id == interface_id))


async def set_monitoring(
    conn: AsyncConnection,
    interface_id: int,
    monitored: bool,
    limit: int,
    clock: Callable[[], datetime],
) -> SelectionResult:
    # Serialize the read/check/write across API processes. The next statement
    # sees the previous writer's commit at PostgreSQL's READ COMMITTED.
    await conn.execute(select(func.pg_advisory_xact_lock(MONITORING_SELECTION_LOCK)))
    device_id = await interface_device(conn, interface_id)
    if device_id is None:
        return "not_found"
    active = monitored_interfaces.c.ended_at.is_(None)
    selection_id = await conn.scalar(
        select(monitored_interfaces.c.id).where(
            active, monitored_interfaces.c.interface_id == interface_id
        )
    )
    if selection_id is not None:
        if not monitored:
            await end_selection(conn, selection_id, clock())
    elif monitored:
        count = await conn.scalar(
            select(func.count()).select_from(monitored_interfaces).where(active)
        )
        if count >= limit:
            return "monitor_limit"
        await conn.execute(
            insert(monitored_interfaces).values(
                interface_id=interface_id, device_id=device_id, selected_at=clock()
            )
        )
    return "ok"


def _polling_queries():
    return snmp_queries.c.mib_object.in_(POLLING_QUERIES)


async def monitoring_snapshot(
    conn: AsyncConnection,
) -> tuple[list[dict[str, Any]], dict[int, list[dict[str, Any]]], dict[int, dict[str, Any]]]:
    """Active selections with at most two samples each and one query per device."""
    active = (
        select(
            monitored_interfaces.c.id.label("selection_id"),
            monitored_interfaces.c.counter_width,
            interfaces.c.id.label("interface_id"),
            interfaces.c.device_id,
            devices.c.sys_name.label("device_name"),
            interfaces.c.if_index,
            interfaces.c.if_name,
            interfaces.c.if_descr,
            interfaces.c.speed_bps,
        )
        .select_from(
            monitored_interfaces.join(interfaces).join(
                devices, devices.c.id == interfaces.c.device_id
            )
        )
        .where(monitored_interfaces.c.ended_at.is_(None))
        .cte()
    )
    items = await conn.execute(select(active).order_by(active.c.device_id, active.c.if_index))
    samples_for_selection = (
        select(interface_samples)
        .where(
            interface_samples.c.interface_id == active.c.interface_id,
            interface_samples.c.selection_id == active.c.selection_id,
        )
        .order_by(interface_samples.c.sampled_at.desc(), interface_samples.c.id.desc())
        .limit(2)
        .lateral()
    )
    samples: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for row in (
        await conn.execute(
            select(samples_for_selection)
            .select_from(active.join(samples_for_selection, true()))
            .order_by(samples_for_selection.c.sampled_at, samples_for_selection.c.id)
        )
    ).mappings():
        samples[row["selection_id"]].append(dict(row))

    active_devices = select(active.c.device_id).distinct().subquery()
    latest_query = (
        select(
            snmp_queries.c.id,
            snmp_queries.c.device_id,
            snmp_queries.c.outcome,
            snmp_queries.c.error_category,
            snmp_queries.c.started_at,
        )
        .where(snmp_queries.c.device_id == active_devices.c.device_id, _polling_queries())
        .order_by(snmp_queries.c.started_at.desc(), snmp_queries.c.id.desc())
        .limit(1)
        .lateral()
    )
    queries = await conn.execute(
        select(latest_query).select_from(active_devices.join(latest_query, true()))
    )
    return (
        [dict(row) for row in items.mappings()],
        dict(samples),
        {row["device_id"]: dict(row) for row in queries.mappings()},
    )


async def previous_sample(
    conn: AsyncConnection, interface_id: int, since: datetime, after: SeriesPosition | None
) -> dict[str, Any] | None:
    # At the start of the range the predecessor is strictly before `since`.
    # On subsequent pages it can also be the sample named by the cursor.
    position = tuple_(interface_samples.c.sampled_at, literal(SAMPLE), interface_samples.c.id)
    boundary = (
        interface_samples.c.sampled_at < since if after is None else position <= tuple_(*after)
    )
    row = (
        (
            await conn.execute(
                select(interface_samples)
                .where(interface_samples.c.interface_id == interface_id, boundary)
                .order_by(interface_samples.c.sampled_at.desc(), interface_samples.c.id.desc())
                .limit(1)
            )
        )
        .mappings()
        .first()
    )
    return None if row is None else dict(row)


async def series_samples(
    conn: AsyncConnection,
    interface_id: int,
    since: datetime,
    until: datetime,
    after: SeriesPosition | None,
    limit: int,
) -> list[dict[str, Any]]:
    position = tuple_(interface_samples.c.sampled_at, literal(SAMPLE), interface_samples.c.id)
    stmt = select(interface_samples).where(
        interface_samples.c.interface_id == interface_id,
        interface_samples.c.sampled_at.between(since, until),
    )
    if after is not None:
        stmt = stmt.where(position > tuple_(*after))
    result = await conn.execute(
        stmt.order_by(interface_samples.c.sampled_at, interface_samples.c.id).limit(limit)
    )
    return [dict(row) for row in result.mappings()]


async def query_gaps(
    conn: AsyncConnection,
    interface_id: int,
    device_id: int,
    since: datetime,
    until: datetime,
    after: SeriesPosition | None,
    limit: int,
) -> list[dict[str, Any]]:
    # The record describes a device query. Associate it only with a selection
    # copied into this cycle and without a sample in it. Keep one gap per cycle.
    found_sample = (
        select(1)
        .where(
            interface_samples.c.run_id == snmp_queries.c.run_id,
            interface_samples.c.interface_id == interface_id,
        )
        .exists()
    )
    failed = (
        select(
            snmp_queries.c.id,
            snmp_queries.c.started_at,
            snmp_queries.c.outcome,
            func.row_number()
            .over(
                partition_by=snmp_queries.c.run_id,
                order_by=(snmp_queries.c.started_at.desc(), snmp_queries.c.id.desc()),
            )
            .label("rank"),
        )
        .join(collection_runs, collection_runs.c.id == snmp_queries.c.run_id)
        .where(
            snmp_queries.c.device_id == device_id,
            snmp_queries.c.started_at.between(since, until),
            snmp_queries.c.outcome.in_(("no_response", "error")),
            _polling_queries(),
            collection_runs.c.kind == "polling",
            collection_runs.c.parameters.contains(
                {
                    "devices": [
                        {"device_id": device_id, "interfaces": [{"interface_id": interface_id}]}
                    ]
                }
            ),
            ~found_sample,
        )
        .subquery()
    )
    stmt = select(failed.c.id, failed.c.started_at, failed.c.outcome).where(failed.c.rank == 1)
    if after is not None:
        position = tuple_(failed.c.started_at, literal(QUERY_GAP), failed.c.id)
        stmt = stmt.where(position > tuple_(*after))
    result = await conn.execute(stmt.order_by(failed.c.started_at, failed.c.id).limit(limit))
    return [dict(row) for row in result.mappings()]

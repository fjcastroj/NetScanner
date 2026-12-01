# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Inventory rows for the sFlow tests: devices, interfaces and addresses with provenance."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import insert, update
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    collection_runs,
    device_addresses,
    devices,
    interfaces,
    snmp_queries,
)

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)


async def make_run(conn: AsyncConnection) -> int:
    return await conn.scalar(
        insert(collection_runs)
        .values(
            kind="discovery",
            status="completed",
            requested_at=T0,
            started_at=T0,
            finished_at=T0,
            parameters={},
        )
        .returning(collection_runs.c.id)
    )


async def _query(conn: AsyncConnection, run: int, device: int, target: str, mib: str) -> int:
    return await conn.scalar(
        insert(snmp_queries)
        .values(
            run_id=run,
            target_address=target,
            device_id=device,
            mib_object=mib,
            operation="walk",
            snmp_version="2c",
            outcome="ok",
            row_count=1,
            request_count=1,
            started_at=T0,
            duration_ms=5,
        )
        .returning(snmp_queries.c.id)
    )


def _group(prefix: str, query: int) -> dict[str, object]:
    return {
        f"{prefix}origin": "observed",
        f"{prefix}first_seen_at": T0,
        f"{prefix}first_query_id": query,
        f"{prefix}last_seen_at": T0,
        f"{prefix}last_query_id": query,
    }


async def make_device(
    conn: AsyncConnection,
    name: str,
    management: str,
    *,
    run: int | None = None,
    table_addresses: tuple[str, ...] = (),
    if_names: dict[int, str] | None = None,
) -> int:
    """A device with its management address, address-table rows and interfaces."""
    run = run or await make_run(conn)
    device = await conn.scalar(insert(devices).values().returning(devices.c.id))
    system = await _query(conn, run, device, management, "SNMPv2-MIB::system")
    await conn.execute(
        update(devices)
        .where(devices.c.id == device)
        .values(sys_name=name, **_group("system_", system))
    )
    await add_address(conn, device, management, "management", run)
    for address in table_addresses:
        await add_address(conn, device, address, "address_table", run)
    if if_names:
        q = await _query(conn, run, device, management, "IF-MIB::ifXTable")
        for if_index, if_name in if_names.items():
            await conn.execute(
                insert(interfaces).values(
                    device_id=device, if_index=if_index, if_name=if_name, **_group("ext_", q)
                )
            )
    return device


async def add_address(
    conn: AsyncConnection, device: int, address: str, source: str, run: int
) -> None:
    mib = "SNMPv2-MIB::system" if source == "management" else "IP-MIB::ipAddrTable"
    q = await _query(conn, run, device, address, mib)
    await conn.execute(
        insert(device_addresses).values(
            device_id=device, address=address, source=source, **_group("", q)
        )
    )

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Polling cycles in tests (add-interface-polling section 3).

A scripted device serves its inventory tables and its counters. The
inventory is created by a real discovery run (``discovery_run.discover``);
then interfaces are selected and cycles run through the real path:
``create_cycle`` with frozen parameters, the claim of a ``polling`` run,
``execute_cycle`` with ``PySnmpClient`` and ``CredentialResolver``.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pysnmp.proto import rfc1902
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.polling.cycle import create_cycle, execute_cycle
from netscanner.snmp.walker import SnmpLimits
from netscanner.store.polling import end_selection, select_interface_row
from netscanner.store.runs import PollingLimits
from netscanner.store.service import Store

from .discovery_run import Network, lab_client
from .snmp_agent import Oid, ScriptedAgent, oid

IF = "1.3.6.1.2.1.2.2.1"
IFX = "1.3.6.1.2.1.31.1.1.1"
UPTIME = oid("1.3.6.1.2.1.1.3.0")
FAST = SnmpLimits(timeout=0.3, retries=0)


def if_oid(column: int, if_index: int) -> Oid:
    return (*oid(IF), column, if_index)


def ifx_oid(column: int, if_index: int) -> Oid:
    return (*oid(IFX), column, if_index)


def counter_device(
    name: str,
    interfaces: int = 4,
    *,
    speed: int = 10**9,
    if_type: int = 6,
    hc: bool = True,
    discontinuity: bool = True,
) -> dict[Oid, object]:
    """System group, ifTable and (if ``hc``) ifXTable with constant counters."""
    data: dict[Oid, object] = {
        oid("1.3.6.1.2.1.1.1.0"): rfc1902.OctetString(f"Scripted switch {name}"),
        oid("1.3.6.1.2.1.1.2.0"): rfc1902.ObjectIdentifier("1.3.6.1.4.1.99999.1"),
        UPTIME: rfc1902.TimeTicks(8_640_000),
        oid("1.3.6.1.2.1.1.5.0"): rfc1902.OctetString(name),
    }
    for i in range(1, interfaces + 1):
        data.update(
            {
                if_oid(1, i): rfc1902.Integer32(i),
                if_oid(2, i): rfc1902.OctetString(f"port{i}"),
                if_oid(3, i): rfc1902.Integer32(if_type),
                if_oid(5, i): rfc1902.Gauge32(min(speed, 2**32 - 1)),
                if_oid(7, i): rfc1902.Integer32(1),
                if_oid(8, i): rfc1902.Integer32(1),
                if_oid(10, i): rfc1902.Counter32(1000 * i),
                if_oid(13, i): rfc1902.Counter32(0),
                if_oid(14, i): rfc1902.Counter32(0),
                if_oid(16, i): rfc1902.Counter32(2000 * i),
                if_oid(19, i): rfc1902.Counter32(0),
                if_oid(20, i): rfc1902.Counter32(0),
            }
        )
        if hc:
            data.update(
                {
                    ifx_oid(1, i): rfc1902.OctetString(f"port{i}"),
                    ifx_oid(6, i): rfc1902.Counter64(10**12 + i),
                    ifx_oid(10, i): rfc1902.Counter64(2 * 10**12 + i),
                    ifx_oid(15, i): rfc1902.Gauge32(speed // 10**6),
                }
            )
            if discontinuity:
                data[ifx_oid(19, i)] = rfc1902.TimeTicks(0)
    return data


async def rows(engine: AsyncEngine, sql: str, **params: object) -> list[dict[str, Any]]:
    async with engine.connect() as conn:
        return [dict(r) for r in (await conn.execute(text(sql), params)).mappings()]


async def set_scope(engine: AsyncEngine, allowed: list[str], exclusions: list[str] = ()) -> None:
    """The discovery settings a cycle copies its scope from (D6)."""
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "UPDATE discovery_settings SET allowed_ranges = CAST(:a AS cidr[]),"
                " exclusions = CAST(:e AS cidr[])"
            ),
            {"a": list(allowed), "e": list(exclusions)},
        )


async def interfaces_of(engine: AsyncEngine, address: str) -> dict[int, int]:
    """if_index -> interface id of the device managed at ``address``."""
    found = await rows(
        engine,
        "SELECT i.if_index, i.id FROM interfaces i JOIN device_addresses a"
        " ON a.device_id = i.device_id AND a.source = 'management'"
        " WHERE host(a.address) = :address",
        address=address,
    )
    return {r["if_index"]: r["id"] for r in found}


async def select(engine: AsyncEngine, interface_id: int) -> int:
    async with engine.begin() as conn:
        return await select_interface_row(conn, interface_id, datetime.now(UTC))


async def deselect(engine: AsyncEngine, selection_id: int) -> None:
    async with engine.begin() as conn:
        await end_selection(conn, selection_id, datetime.now(UTC))


@dataclass
class Cycle:
    run_id: int
    status: str
    record: dict[str, Any]
    queries: list[dict[str, Any]]
    samples: list[dict[str, Any]]

    @property
    def summary(self) -> dict[str, Any]:
        return self.record["summary"]

    @property
    def datagrams(self) -> int:
        return self.summary["reported_datagrams"]


async def create(engine: AsyncEngine, *, max_datagrams: int = 2000, max_varbinds: int = 33) -> int:
    run_id = await create_cycle(
        Store(engine), PollingLimits(max_datagrams=max_datagrams, max_varbinds=max_varbinds)
    )
    assert run_id is not None
    return run_id


async def run(
    engine: AsyncEngine,
    secret_key: str,
    network: Network,
    run_id: int,
    *,
    snmp_limits: SnmpLimits = FAST,
    v3_context: str = "",
) -> Cycle:
    """Claim the pending polling run and execute it to its end."""
    store = Store(engine)
    assert await store.claim_pending_run(("polling",)) == run_id
    client, resolver = lab_client(
        engine, secret_key, network, snmp_limits=snmp_limits, v3_context=v3_context
    )
    status = await execute_cycle(store, client, resolver, run_id)
    return await read(engine, run_id, status)


async def read(engine: AsyncEngine, run_id: int, status: str) -> Cycle:
    [record] = await rows(engine, "SELECT * FROM collection_runs WHERE id = :r", r=run_id)
    queries = await rows(
        engine,
        "SELECT id, device_id, mib_object, operation, outcome, error_category, row_count,"
        " rejected_count, request_count FROM snmp_queries WHERE run_id = :r ORDER BY id",
        r=run_id,
    )
    samples = await rows(
        engine, "SELECT * FROM interface_samples WHERE run_id = :r ORDER BY id", r=run_id
    )
    return Cycle(run_id, status, record, queries, samples)


async def cycle(engine: AsyncEngine, secret_key: str, network: Network, **kwargs: Any) -> Cycle:
    limits = {k: kwargs.pop(k) for k in ("max_datagrams", "max_varbinds") if k in kwargs}
    return await run(engine, secret_key, network, await create(engine, **limits), **kwargs)


def requests_of(agent: ScriptedAgent, before: int) -> int:
    return agent.requests - before

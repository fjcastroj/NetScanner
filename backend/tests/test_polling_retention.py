# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Retention of samples (add-interface-polling 4.3, design D13).

Four cycles poll sw-a and sw-b; both agents restart between the first and
the second. sw-b's restart is verified by a discovery run, sw-a's is not.
The first three cycles, both discovery runs and the restarts are then moved
eight days back, and retention of seven days applied in batches of one.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from pysnmp.proto import rfc1902
from sqlalchemy import text

from netscanner.store.service import Store

from . import test_polling_cycle
from .polling_run import UPTIME, rows, select
from .test_polling_cycle import INVENTORY_TABLES, B, Devices
from .test_polling_restarts import rediscover

pytestmark = pytest.mark.db
devices = test_polling_cycle.devices
secret_key = test_polling_cycle.secret_key

# The inventory tables, as the cycle tests list them, and the selections.
INVENTORY = (*INVENTORY_TABLES, "monitored_interfaces")

DISCOVERY_QUERIES = (
    "snmp_queries q JOIN collection_runs r ON r.id = q.run_id AND r.kind = 'discovery'"
)


async def count(devices: Devices, table: str) -> int:
    [r] = await rows(devices.engine, f"SELECT count(*) AS n FROM {table}")  # noqa: S608 - fixed names
    return r["n"]


async def age(devices: Devices, run_ids: list[int], days: int = 8) -> None:
    """Move the runs, their queries and samples, and every restart ``days`` back."""
    back = {"d": days, "r": run_ids}
    async with devices.engine.begin() as conn:
        for sql in (
            "UPDATE interface_samples SET sampled_at = sampled_at - make_interval(days => :d)"
            " WHERE run_id = ANY(:r)",
            "UPDATE snmp_queries SET started_at = started_at - make_interval(days => :d)"
            " WHERE run_id = ANY(:r)",
            "UPDATE collection_runs SET requested_at = requested_at - make_interval(days => :d),"
            " started_at = started_at - make_interval(days => :d),"
            " finished_at = finished_at - make_interval(days => :d) WHERE id = ANY(:r)",
            "UPDATE agent_restarts SET detected_at = detected_at - make_interval(days => :d),"
            " checked_at = checked_at - make_interval(days => :d)",
        ):
            await conn.execute(text(sql), back)


async def test_retention_removes_old_rows_and_keeps_unverified_restarts(
    devices: Devices,
) -> None:
    sequence = [rfc1902.TimeTicks(t) for t in (100, 200)]
    devices.a.behaviour.sequences[UPTIME] = [rfc1902.TimeTicks(8_640_000), *sequence]
    # sw-b's first cycle sends two GETs (the 32-bit fallback).
    devices.b.behaviour.sequences[UPTIME] = [rfc1902.TimeTicks(8_640_000)] * 2 + sequence
    await select(devices.engine, devices.a_if[1])
    await select(devices.engine, devices.b_if[1])
    cycles = [await devices.cycle() for _ in range(4)]
    assert [c.summary["restarts_detected"] for c in cycles] == [0, 2, 0, 0]
    discovery = await rediscover(devices, B)
    store = Store(devices.engine)
    assert len(await store.check_restarts(discovery)) == 1  # sw-b's, not sw-a's
    restarts = {
        r["device_id"]: r
        for r in await rows(devices.engine, "SELECT * FROM agent_restarts ORDER BY id")
    }
    [kept_restart] = [r for r in restarts.values() if r["checked_at"] is None]
    discoveries = [
        r["id"]
        for r in await rows(
            devices.engine, "SELECT id FROM collection_runs WHERE kind = 'discovery'"
        )
    ]
    old = [c.run_id for c in cycles[:3]]
    await age(devices, old + discoveries)
    inventory = {table: await count(devices, table) for table in INVENTORY}
    discovery_queries = await count(devices, DISCOVERY_QUERIES)
    run_devices = await count(devices, "run_devices")

    counts = await store.apply_retention(timedelta(days=7), batch=1)

    # Samples of the three old cycles (two per cycle), the verified restart, and
    # the first and third runs with their queries (3 + 2: sw-b's first cycle also
    # recorded the 64-bit query before the fallback). The second run is kept: the
    # unverified restart points to it.
    assert counts == {"samples": 6, "restarts": 1, "queries": 5, "runs": 2}
    left = await rows(devices.engine, "SELECT run_id FROM interface_samples")
    assert {r["run_id"] for r in left} == {cycles[3].run_id}
    [restart] = await rows(devices.engine, "SELECT * FROM agent_restarts")
    assert restart["id"] == kept_restart["id"] and restart["checked_at"] is None
    # The unverified restart keeps its run and its query, though its sample is gone.
    assert await rows(
        devices.engine, "SELECT id FROM snmp_queries WHERE id = :q", q=restart["query_id"]
    )
    polling = await rows(
        devices.engine, "SELECT id FROM collection_runs WHERE kind = 'polling' ORDER BY id"
    )
    assert [r["id"] for r in polling] == [cycles[1].run_id, cycles[3].run_id]
    assert restart["run_id"] == cycles[1].run_id
    # Discovery runs, their queries and the inventory are untouched, old as they are.
    after = await rows(devices.engine, "SELECT id FROM collection_runs WHERE kind = 'discovery'")
    assert [r["id"] for r in after] == discoveries
    assert (
        await count(
            devices,
            DISCOVERY_QUERIES,
        )
        == discovery_queries
    )
    assert await count(devices, "run_devices") == run_devices
    assert {table: await count(devices, table) for table in INVENTORY} == inventory

    # A second pass finds nothing more to delete.
    assert await store.apply_retention(timedelta(days=7)) == {
        "samples": 0, "restarts": 0, "queries": 0, "runs": 0,
    }  # fmt: skip


async def test_samples_inside_the_limit_are_kept(devices: Devices) -> None:
    await select(devices.engine, devices.a_if[1])
    cycles = [await devices.cycle() for _ in range(2)]
    await age(devices, [cycles[0].run_id], days=6)
    counts = await Store(devices.engine).apply_retention(timedelta(days=7))
    assert counts == {"samples": 0, "restarts": 0, "queries": 0, "runs": 0}
    assert await count(devices, "interface_samples") == 2

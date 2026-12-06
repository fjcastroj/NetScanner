# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Migration 0008 and the storage of sFlow data (add-sflow-analysis tasks 2.1, 2.2)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from ipaddress import ip_address

import pytest
from alembic import command
from sqlalchemy import insert, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.db import create_engine
from netscanner.migrate import alembic_config, upgrade
from netscanner.store import registry, traffic
from netscanner.store.models import (
    devices,
    interfaces,
    sflow_counter_samples,
    sflow_drops,
    sflow_receptions,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)
from netscanner.store.traffic import (
    CounterRecord,
    Estimate,
    InterfaceAggregate,
    IntervalRecord,
    Reception,
    TopAggregate,
)

from .conftest import TestDatabase, fresh_database
from .sflow_db import T0, make_device

pytestmark = pytest.mark.db

SFLOW_TABLES = {
    "flow_receptions",
    "traffic_interface_aggregates",
    "traffic_top_aggregates",
    "sflow_counter_samples",
    "flow_drops",
}


def test_migration_0008_upgrade_and_downgrade(test_db: TestDatabase) -> None:
    async def tables(settings) -> set[str]:
        engine = create_engine(settings)
        try:
            async with engine.connect() as conn:
                return set(await conn.run_sync(lambda c: inspect(c).get_table_names()))
        finally:
            await engine.dispose()

    with fresh_database(test_db) as settings:
        assert upgrade(settings) == 0
        head = asyncio.run(tables(settings))
        assert head >= SFLOW_TABLES
        command.downgrade(alembic_config(settings), "0007")
        down = asyncio.run(tables(settings))
        # Going down to 0007 also undoes 0010 (add-host-location).
        assert down == head - SFLOW_TABLES - {"fdb_entries", "fdb_attempts", "aggregate_members"}
        assert {"devices", "interfaces", "interface_samples"} <= down
        assert upgrade(settings) == 0
        assert asyncio.run(tables(settings)) == head


def reception(device_id: int, **overrides: object) -> Reception:
    values: dict[str, object] = {
        "device_id": device_id,
        "agent_address": ip_address("10.99.0.2"),
        "source_address": ip_address("192.0.2.254"),
        "interval_start": T0,
        "interval_seconds": 60,
        "datagrams": 9,
        "first_received_at": T0 + timedelta(seconds=1),
        "last_received_at": T0 + timedelta(seconds=59),
        "sequence_gaps": 1,
        "skipped": {"unknown_record": 2},
    }
    values.update(overrides)
    return Reception(**values)  # type: ignore[arg-type]


def record(device_id: int, **overrides: object) -> IntervalRecord:
    est = Estimate(bytes=700_000, frames=500, samples=2, variance=3.69e11)
    return IntervalRecord(
        reception=reception(device_id, **overrides),
        interfaces=(
            InterfaceAggregate(524, est, Estimate(), 100, 400),
            InterfaceAggregate(999, Estimate(), est, 100, 400, drops=3),
        ),
        tops=(
            TopAggregate("sender", "192.0.2.10", est, 100, 400),
            TopAggregate("sender", "other", Estimate(1, 1, 1, 0.0), 100, 100),
        ),
        counters=(CounterRecord(524, T0 + timedelta(seconds=40), 7, 10**9, 2**64 - 1, 5),),
    )


@pytest.fixture
async def device(engine: AsyncEngine) -> int:
    async with engine.begin() as conn:
        return await make_device(
            conn, "lab-sw-01", "10.99.0.2", if_names={524: "ge-0/0/23", 525: "ge-0/0/24"}
        )


async def test_interval_round_trip_and_interface_mapping(engine: AsyncEngine, device: int) -> None:
    async with engine.begin() as conn:
        reception_id = await traffic.store_interval(conn, record(device))
        assert reception_id is not None
        # The same interval again stores nothing (a flush retried after a lost commit).
        assert await traffic.store_interval(conn, record(device)) is None
    async with engine.connect() as conn:
        rows = (
            await conn.execute(
                select(
                    traffic_interface_aggregates.c.if_index,
                    traffic_interface_aggregates.c.interface_id,
                    traffic_interface_aggregates.c.in_bytes,
                    traffic_interface_aggregates.c.origin,
                ).order_by(traffic_interface_aggregates.c.if_index)
            )
        ).all()
        known = await conn.scalar(select(interfaces.c.id).where(interfaces.c.if_index == 524))
    assert rows == [(524, known, 700_000, "inferred"), (999, None, 0, "inferred")]


async def test_counter_sample_reads_back_with_its_source(engine: AsyncEngine, device: int) -> None:
    async with engine.begin() as conn:
        reception_id = await traffic.store_interval(conn, record(device))
    async with engine.connect() as conn:
        (sample,) = await traffic.read_counter_samples(conn, device)
    assert sample["sys_name"] == "lab-sw-01"
    assert sample["protocol"] == "sFlow v5"
    assert sample["origin"] == "observed"
    assert sample["received_at"] == T0 + timedelta(seconds=40)
    assert sample["in_octets"] == 2**64 - 1
    src = sample["reception"]
    assert src["id"] == reception_id
    assert src["agent_address"] == "10.99.0.2"
    assert src["source_address"] == {"value": "192.0.2.254", "reliable": False}
    assert (src["datagrams"], src["sequence_gaps"], src["interval_start"]) == (9, 1, T0)


async def test_tracing_a_top_estimate(engine: AsyncEngine, device: int) -> None:
    async with engine.begin() as conn:
        await traffic.store_interval(conn, record(device))
    async with engine.connect() as conn:
        top_id = await conn.scalar(
            select(traffic_top_aggregates.c.id).where(traffic_top_aggregates.c.key == "192.0.2.10")
        )
        trace = await traffic.trace_top(conn, top_id)
    assert trace is not None
    assert (trace["sys_name"], trace["method"], trace["origin"]) == (
        "lab-sw-01",
        "sflow-sample-scaling",
        "inferred",
    )
    assert trace["reception"]["datagrams"] == 9
    assert trace["reception"]["last_received_at"] == T0 + timedelta(seconds=59)


async def test_rows_without_a_reception_of_the_same_device_are_refused(
    engine: AsyncEngine, device: int
) -> None:
    async with engine.begin() as conn:
        other = await make_device(conn, "lab-sw-02", "10.99.0.3")
        reception_id = await traffic.store_interval(conn, record(device))
    row = {
        "dimension": "sender",
        "key": "192.0.2.99",
        "bytes": 1,
        "frames": 1,
        "samples": 1,
        "variance": 0.0,
        "min_rate": 1,
        "max_rate": 1,
        "origin": "inferred",
        "method": "sflow-sample-scaling",
    }
    for ref in (
        {"reception_id": reception_id, "device_id": other},
        {"reception_id": 99999, "device_id": device},
    ):
        with pytest.raises(IntegrityError, match="fk_traffic_top_aggregates_reception"):
            async with engine.begin() as conn:
                await conn.execute(insert(traffic_top_aggregates).values(**row, **ref))


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"origin": "observed"}, "provenance"),
        ({"method": "counter-delta"}, "method"),
        ({"dimension": "vlan"}, "dimension"),
        ({"min_rate": 0}, "rates"),
        ({"bytes": -1}, "estimate_values"),
    ],
)
async def test_top_aggregate_rules(
    engine: AsyncEngine, device: int, values: dict, constraint: str
) -> None:
    async with engine.begin() as conn:
        reception_id = await traffic.store_interval(conn, record(device))
    row = {
        "reception_id": reception_id,
        "device_id": device,
        "dimension": "receiver",
        "key": "198.51.100.20",
        "bytes": 1,
        "frames": 1,
        "samples": 1,
        "variance": 0.0,
        "min_rate": 1,
        "max_rate": 1,
        "origin": "inferred",
        "method": "sflow-sample-scaling",
        **values,
    }
    with pytest.raises(IntegrityError, match=constraint):
        async with engine.begin() as conn:
            await conn.execute(insert(traffic_top_aggregates).values(**row))


async def test_counter_sample_must_be_observed(engine: AsyncEngine, device: int) -> None:
    async with engine.begin() as conn:
        reception_id = await traffic.store_interval(conn, record(device))
    with pytest.raises(IntegrityError, match="always_observed"):
        async with engine.begin() as conn:
            await conn.execute(
                insert(sflow_counter_samples).values(
                    reception_id=reception_id, device_id=device, if_index=525,
                    received_at=T0, sequence=1, if_speed=0, in_octets=0, out_octets=0,
                    in_errors=0, out_errors=0, in_discards=0, out_discards=0, if_status=0,
                    origin="inferred",
                )
            )  # fmt: skip


async def test_drop_counts_add_up_and_carry_no_address(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await traffic.record_drops(
            conn, T0, 60, {("unknown_agent", ""): 2, ("other_protocol", "netflow/9"): 1}
        )
        await traffic.record_drops(conn, T0, 60, {("unknown_agent", ""): 3})
    async with engine.connect() as conn:
        rows = (
            await conn.execute(
                select(sflow_drops.c.reason, sflow_drops.c.protocol, sflow_drops.c.count).order_by(
                    sflow_drops.c.reason
                )
            )
        ).all()
    assert rows == [("other_protocol", "netflow/9", 1), ("unknown_agent", "", 5)]
    assert {c.name for c in sflow_drops.columns} == {
        "id", "interval_start", "interval_seconds", "reason", "protocol", "listen_port", "count",
    }  # fmt: skip


@pytest.mark.parametrize(
    ("reason", "protocol"),
    [
        ("other_protocol", ""),
        ("unknown_agent", "netflow/9"),
        ("other_protocol", "sflow/5"),
        ("x", ""),
    ],
)
async def test_drop_rules(engine: AsyncEngine, reason: str, protocol: str) -> None:
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.execute(
                insert(sflow_drops).values(
                    interval_start=T0,
                    interval_seconds=60,
                    reason=reason,
                    protocol=protocol,
                    count=1,
                )
            )


async def test_retention_keeps_the_inventory(engine: AsyncEngine, device: int) -> None:
    old, recent = T0 - timedelta(days=8), T0
    async with engine.begin() as conn:
        early = {"interval_start": old, "first_received_at": old, "last_received_at": old}
        await traffic.store_interval(conn, record(device, **early))
        await traffic.store_interval(conn, record(device))
        await traffic.record_drops(conn, old, 60, {("malformed", ""): 1})
        await traffic.record_drops(conn, recent, 60, {("malformed", ""): 1})
        counts = await traffic.apply_retention(
            conn, T0 + timedelta(minutes=5), timedelta(days=7), batch=1
        )
    assert counts == {"receptions": 1, "drops": 1}
    async with engine.connect() as conn:
        assert await traffic.count_rows(conn, sflow_receptions) == 1
        assert await traffic.count_rows(conn, traffic_top_aggregates) == 2
        assert await traffic.count_rows(conn, traffic_interface_aggregates) == 2
        assert await traffic.count_rows(conn, sflow_counter_samples) == 1
        assert await traffic.count_rows(conn, devices) == 1
        assert await traffic.count_rows(conn, interfaces) == 2


async def test_agent_address_rows_carry_the_run(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        dev = await make_device(conn, "lab-sw-01", "10.99.0.2", table_addresses=("192.0.2.1",))
        rows = await traffic.agent_address_rows(conn)
    assert {(str(r.address), r.device_id, r.source) for r in rows} == {
        ("10.99.0.2", dev, "management"),
        ("192.0.2.1", dev, "address_table"),
    }
    assert len({r.run_id for r in rows}) == 1


def test_methods_are_registered_as_inferred() -> None:
    for name in ("sflow-sample-scaling", "sflow-mean-deviation"):
        method = registry.get_method(name)
        assert (method.origin, method.version) == (registry.Origin.INFERRED, 1)

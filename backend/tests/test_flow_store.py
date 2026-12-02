# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Flow receptions for sFlow and NetFlow (add-netflow-v5-input tasks 2.1, 2.2)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from ipaddress import ip_address
from typing import Any

import pytest
from alembic import command
from sqlalchemy import insert, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.db import create_engine
from netscanner.migrate import alembic_config, upgrade
from netscanner.store import traffic
from netscanner.store.models import (
    flow_drops,
    flow_receptions,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)
from netscanner.store.traffic import (
    Estimate,
    InterfaceAggregate,
    IntervalRecord,
    Reception,
    StoreError,
    TopAggregate,
)

from .conftest import TestDatabase, fresh_database
from .sflow_db import T0, make_device

pytestmark = pytest.mark.db

SRX = "10.99.0.13"
PORT = 2055
EARLIER = T0 - timedelta(seconds=60)


def evidence(device_id: int, port: int = PORT) -> dict[str, Any]:
    return {
        "listen_port": port,
        "address": SRX,
        "matched": {"device_id": device_id, "source": "management", "run_id": 1},
    }


def netflow_reception(device_id: int, **overrides: object) -> Reception:
    values: dict[str, object] = {
        "device_id": device_id,
        "agent_address": ip_address(SRX),
        "source_address": ip_address("192.0.2.254"),
        "interval_start": T0,
        "interval_seconds": 60,
        "datagrams": 4,
        "first_received_at": T0 + timedelta(seconds=1),
        "last_received_at": T0 + timedelta(seconds=50),
        "protocol": "netflow/5",
        "listen_port": PORT,
        "attribution_method": "netflow-port-assignment",
        "attribution_evidence": evidence(device_id),
        "flows": 90,
        "lost_flows": 30,
        "clock_offset_ms": 120_000,
    }
    values.update(overrides)
    return Reception(**values)  # type: ignore[arg-type]


def counted(bytes_: int, flows: int = 1) -> Estimate:
    return Estimate(bytes=bytes_, frames=bytes_ // 100, flows=flows)


def netflow_record(device_id: int, **overrides: object) -> IntervalRecord:
    return IntervalRecord(
        reception=netflow_reception(device_id, **overrides),
        interfaces=(
            InterfaceAggregate(7, counted(50_000, 3), Estimate(), 0, 0, basis="counted"),
            InterfaceAggregate(
                7, counted(10_000), Estimate(), 0, 0, basis="apportioned", interval_start=EARLIER
            ),
            InterfaceAggregate(7, counted(4_000), Estimate(), 0, 0, basis="apportioned"),
        ),
        tops=(
            TopAggregate("sender", "192.0.2.10", counted(50_000, 3), 0, 0, basis="counted"),
            TopAggregate(
                "sender", "192.0.2.10", counted(10_000), 0, 0, "apportioned", interval_start=EARLIER
            ),
        ),
    )


@pytest.fixture
async def srx(engine: AsyncEngine) -> int:
    async with engine.begin() as conn:
        return await make_device(conn, "srx-01", SRX, if_names={7: "ge-0/0/1"})


# --- store (task 2.2) -------------------------------------------------------------


async def test_netflow_interval_with_late_parts(engine: AsyncEngine, srx: int) -> None:
    async with engine.begin() as conn:
        reception_id = await traffic.store_interval(conn, netflow_record(srx))
        assert reception_id is not None
        # The same reception again stores nothing.
        assert await traffic.store_interval(conn, netflow_record(srx)) is None
    async with engine.connect() as conn:
        r = (await conn.execute(select(flow_receptions))).mappings().one()
        rows = (
            await conn.execute(
                select(
                    traffic_interface_aggregates.c.interval_start,
                    traffic_interface_aggregates.c.basis,
                    traffic_interface_aggregates.c.in_bytes,
                    traffic_interface_aggregates.c.in_flows,
                    traffic_interface_aggregates.c.origin,
                    traffic_interface_aggregates.c.method,
                ).order_by(traffic_interface_aggregates.c.id)
            )
        ).all()
    assert (r["protocol"], r["listen_port"], str(r["exporter_address"])) == ("netflow/5", PORT, SRX)
    assert (r["attribution_method"], r["attribution_origin"]) == (
        "netflow-port-assignment",
        "inferred",
    )
    assert r["attribution_evidence"] == evidence(srx)
    assert (r["flows"], r["lost_flows"], r["clock_offset_ms"]) == (90, 30, 120_000)
    assert rows == [
        (None, "counted", 50_000, 3, "observed", "netflow-exporter-count"),
        (EARLIER, "apportioned", 10_000, 1, "inferred", "netflow-uniform-apportioning"),
        (None, "apportioned", 4_000, 1, "inferred", "netflow-uniform-apportioning"),
    ]


async def test_sflow_and_netflow_receptions_of_one_device(engine: AsyncEngine, srx: int) -> None:
    sflow = IntervalRecord(
        Reception(
            device_id=srx,
            agent_address=ip_address(SRX),
            interval_start=T0,
            interval_seconds=60,
            datagrams=1,
            first_received_at=T0,
            last_received_at=T0,
            assignment_mismatch=2,
        )
    )
    async with engine.begin() as conn:
        assert await traffic.store_interval(conn, sflow) is not None
        assert await traffic.store_interval(conn, netflow_record(srx)) is not None
        # Another port of the same exporter is another reception.
        other = netflow_record(srx, listen_port=2056, attribution_evidence=evidence(srx, 2056))
        assert await traffic.store_interval(conn, other) is not None
        assert await traffic.count_rows(conn, flow_receptions) == 3


@pytest.mark.parametrize(
    "overrides",
    [
        {"attribution_evidence": {}},
        {"attribution_evidence": {"listen_port": PORT, "address": SRX}},
        {"attribution_evidence": {**evidence(1), "extra": "x"}},
        {"listen_port": 2056},  # the evidence names another port
        {"attribution_method": "sflow-agent-address"},
        {"attribution_method": "guess"},
    ],
)
async def test_netflow_reception_without_its_evidence_is_refused(
    engine: AsyncEngine, srx: int, overrides: dict[str, object]
) -> None:
    async with engine.begin() as conn:
        with pytest.raises(StoreError):
            await traffic.store_interval(conn, netflow_record(srx, **overrides))
        assert await traffic.count_rows(conn, flow_receptions) == 0


async def test_netflow_evidence_of_another_device_is_refused(engine: AsyncEngine, srx: int) -> None:
    async with engine.begin() as conn:
        with pytest.raises(StoreError):
            await traffic.store_interval(
                conn, netflow_record(srx, attribution_evidence=evidence(srx + 1))
            )


async def test_counted_sflow_values_are_refused(engine: AsyncEngine, srx: int) -> None:
    record = IntervalRecord(
        Reception(
            device_id=srx,
            agent_address=ip_address(SRX),
            interval_start=T0,
            interval_seconds=60,
            datagrams=1,
            first_received_at=T0,
            last_received_at=T0,
        ),
        interfaces=(InterfaceAggregate(7, counted(1), Estimate(), 0, 0, basis="counted"),),
    )
    async with engine.begin() as conn:
        with pytest.raises(StoreError):
            await traffic.store_interval(conn, record)


async def test_traffic_interval_after_its_reception_is_refused(
    engine: AsyncEngine, srx: int
) -> None:
    later = T0 + timedelta(seconds=60)
    record = IntervalRecord(
        netflow_reception(srx),
        interfaces=(
            InterfaceAggregate(
                7, counted(1), Estimate(), 0, 0, "apportioned", interval_start=later
            ),
        ),
    )
    async with engine.begin() as conn:
        with pytest.raises(StoreError):
            await traffic.store_interval(conn, record)


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"basis": "counted", "origin": "inferred"}, "provenance"),
        ({"basis": "counted", "method": "netflow-sample-scaling"}, "provenance"),
        ({"basis": "counted", "apportioned": True}, "provenance"),
        ({"basis": "apportioned", "origin": "observed"}, "provenance"),
        ({"basis": "counted", "min_rate": 1, "max_rate": 1}, "rates"),
        ({"basis": "measured"}, "basis"),
        ({"flows": -1}, "estimate_values"),
    ],
)
async def test_value_rules_in_the_database(
    engine: AsyncEngine, srx: int, values: dict[str, object], constraint: str
) -> None:
    async with engine.begin() as conn:
        reception_id = await traffic.store_interval(conn, netflow_record(srx))
    row = {
        "reception_id": reception_id,
        "device_id": srx,
        "basis": "counted",
        "dimension": "receiver",
        "key": "198.51.100.20",
        "bytes": 1,
        "frames": 1,
        "samples": 0,
        "variance": 0.0,
        "flows": 1,
        "min_rate": 0,
        "max_rate": 0,
        "origin": "observed",
        "method": "netflow-exporter-count",
        **values,
    }
    with pytest.raises(IntegrityError, match=constraint):
        async with engine.begin() as conn:
            await conn.execute(insert(traffic_top_aggregates).values(**row))


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"listen_port": None}, "attribution"),
        ({"attribution_evidence": {}}, "attribution"),
        ({"attribution_origin": "observed"}, "attribution"),
        ({"protocol": "sflow/5"}, "attribution"),
        ({"protocol": "netflow/9"}, "protocol"),
        ({"sequence_gaps": 1}, "protocol_counts"),
    ],
)
async def test_reception_rules_in_the_database(
    engine: AsyncEngine, srx: int, values: dict[str, object], constraint: str
) -> None:
    row = {
        "device_id": srx,
        "protocol": "netflow/5",
        "exporter_address": SRX,
        "listen_port": PORT,
        "interval_start": T0,
        "interval_seconds": 60,
        "datagrams": 1,
        "first_received_at": T0,
        "last_received_at": T0,
        "attribution_method": "netflow-port-assignment",
        "attribution_origin": "inferred",
        "attribution_evidence": evidence(srx),
        **values,
    }
    with pytest.raises(IntegrityError, match=constraint):
        async with engine.begin() as conn:
            await conn.execute(insert(flow_receptions).values(**row))


async def test_netflow_drops_carry_their_port(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await traffic.record_drops(
            conn,
            T0,
            60,
            {
                ("unknown_exporter", "netflow/5", 2056): 3,
                ("unknown_agent", ""): 1,
                ("malformed", "netflow/5", PORT): 1,
            },
        )
        await traffic.record_drops(conn, T0, 60, {("unknown_exporter", "netflow/5", 2056): 2})
    async with engine.connect() as conn:
        rows = (
            await conn.execute(
                select(
                    flow_drops.c.reason,
                    flow_drops.c.protocol,
                    flow_drops.c.listen_port,
                    flow_drops.c.count,
                ).order_by(flow_drops.c.reason)
            )
        ).all()
    assert rows == [
        ("malformed", "netflow/5", PORT, 1),
        ("unknown_agent", "", None, 1),
        ("unknown_exporter", "netflow/5", 2056, 5),
    ]


@pytest.mark.parametrize(
    ("reason", "protocol", "port"),
    [
        ("unknown_exporter", "", 2056),  # a NetFlow reason names its protocol
        ("unknown_agent", "", 2056),  # sFlow drops carry no port
        ("unknown_agent", "netflow/5", None),
        ("other_protocol", "sflow/5", None),
        ("unknown_exporter", "netflow/5", 70000),
    ],
)
async def test_drop_rules_per_reason(
    engine: AsyncEngine, reason: str, protocol: str, port: int | None
) -> None:
    with pytest.raises(IntegrityError):
        async with engine.begin() as conn:
            await conn.execute(
                insert(flow_drops).values(
                    interval_start=T0,
                    interval_seconds=60,
                    reason=reason,
                    protocol=protocol,
                    listen_port=port,
                    count=1,
                )
            )


async def test_retention_deletes_late_parts_with_their_reception(
    engine: AsyncEngine, srx: int
) -> None:
    async with engine.begin() as conn:
        await traffic.store_interval(conn, netflow_record(srx))
        counts = await traffic.apply_retention(
            conn, T0 + timedelta(days=7, seconds=1), timedelta(days=7)
        )
        assert counts["receptions"] == 1
        for table in (traffic_interface_aggregates, traffic_top_aggregates):
            assert await traffic.count_rows(conn, table) == 0


async def test_tracing_a_netflow_value(engine: AsyncEngine, srx: int) -> None:
    async with engine.begin() as conn:
        await traffic.store_interval(conn, netflow_record(srx))
    async with engine.connect() as conn:
        top_id = await conn.scalar(
            select(traffic_top_aggregates.c.id).where(
                traffic_top_aggregates.c.basis == "apportioned"
            )
        )
        trace = await traffic.trace_top(conn, top_id)
    assert trace is not None
    assert (trace["protocol"], trace["basis"], trace["interval_start"]) == (
        "NetFlow v5",
        "apportioned",
        EARLIER,
    )
    reception = trace["reception"]
    assert (reception["protocol"], reception["listen_port"], reception["lost_flows"]) == (
        "netflow/5",
        PORT,
        30,
    )
    assert reception["interval_start"] == T0
    assert reception["attribution"]["method"] == "netflow-port-assignment"
    assert reception["attribution"]["origin"] == "inferred"


# --- migration 0009 (task 2.1) ------------------------------------------------------

SFLOW_ROWS_0008 = (
    "INSERT INTO devices DEFAULT VALUES",
    "INSERT INTO sflow_receptions (device_id, agent_address, interval_start, interval_seconds,"
    " datagrams, first_received_at, last_received_at)"
    " SELECT id, '10.99.0.2', :t0, 60, 3, :t0, :t0 FROM devices",
    "INSERT INTO traffic_interface_aggregates (reception_id, device_id, if_index, in_bytes,"
    " in_frames, in_samples, in_variance, out_bytes, out_frames, out_samples, out_variance,"
    " min_rate, max_rate, origin, method)"
    " SELECT id, device_id, 524, 700000, 500, 2, 1.0, 0, 0, 0, 0.0, 100, 400, 'inferred',"
    " 'sflow-sample-scaling' FROM sflow_receptions",
    "INSERT INTO traffic_top_aggregates (reception_id, device_id, dimension, key, bytes,"
    " frames, samples, variance, min_rate, max_rate, origin, method)"
    " SELECT id, device_id, 'sender', '192.0.2.10', 700000, 500, 2, 1.0, 100, 400,"
    " 'inferred', 'sflow-sample-scaling' FROM sflow_receptions",
    "INSERT INTO sflow_drops (interval_start, interval_seconds, reason, protocol, count)"
    " VALUES (:t0, 60, 'other_protocol', 'netflow/9', 2), (:t0, 60, 'unknown_agent', '', 1)",
)


async def _run(settings, statements: tuple[str, ...]) -> None:
    engine = create_engine(settings)
    try:
        async with engine.begin() as conn:
            for statement in statements:
                await conn.execute(text(statement), {"t0": T0})
    finally:
        await engine.dispose()


async def _fetch(settings, statement: str) -> list[tuple]:
    engine = create_engine(settings)
    try:
        async with engine.connect() as conn:
            return [tuple(r) for r in await conn.execute(text(statement))]
    finally:
        await engine.dispose()


def test_migration_0009_keeps_sflow_data(test_db: TestDatabase) -> None:
    with fresh_database(test_db) as settings:
        config = alembic_config(settings)
        command.upgrade(config, "0008")
        asyncio.run(_run(settings, SFLOW_ROWS_0008))
        assert upgrade(settings) == 0
        receptions = asyncio.run(
            _fetch(
                settings,
                "SELECT protocol, host(exporter_address), listen_port, attribution_method,"
                " attribution_origin, attribution_evidence::text, flows, lost_flows"
                " FROM flow_receptions",
            )
        )
        assert receptions == [
            ("sflow/5", "10.99.0.2", None, "sflow-agent-address", "observed", "{}", 0, 0)
        ]
        for table in ("traffic_interface_aggregates", "traffic_top_aggregates"):
            rows = asyncio.run(
                _fetch(settings, f"SELECT interval_start, basis, apportioned, origin FROM {table}")  # noqa: S608
            )
            assert rows == [(None, "sampled", False, "inferred")]
        drops = asyncio.run(
            _fetch(
                settings, "SELECT reason, protocol, listen_port, count FROM flow_drops ORDER BY 1"
            )
        )
        assert drops == [("other_protocol", "netflow/9", None, 2), ("unknown_agent", "", None, 1)]

        # Down again: the sFlow data is kept under the old names.
        command.downgrade(config, "0008")
        back = asyncio.run(
            _fetch(settings, "SELECT host(agent_address), datagrams FROM sflow_receptions")
        )
        assert back == [("10.99.0.2", 3)]
        assert asyncio.run(_fetch(settings, "SELECT count(*) FROM sflow_drops")) == [(2,)]
        assert upgrade(settings) == 0


def test_migration_0009_downgrade_refused_with_netflow_data(test_db: TestDatabase) -> None:
    with fresh_database(test_db) as settings:
        assert upgrade(settings) == 0
        asyncio.run(
            _run(
                settings,
                (
                    "INSERT INTO flow_drops (interval_start, interval_seconds, reason, protocol,"
                    " listen_port, count)"
                    " VALUES (:t0, 60, 'unknown_exporter', 'netflow/5', 2055, 1)",
                ),
            )
        )
        with pytest.raises(RuntimeError, match="NetFlow data exists"):
            command.downgrade(alembic_config(settings), "0008")
        assert asyncio.run(_fetch(settings, "SELECT count(*) FROM flow_drops")) == [(1,)]

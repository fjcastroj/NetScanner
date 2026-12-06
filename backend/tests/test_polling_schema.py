# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Migration 0006 and its constraints (add-interface-polling task 1.1, design D1, D2, D5, D9).

Each test names the constraint it expects to refuse the row, so a failure
shows which rule the database no longer enforces.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from alembic import command
from sqlalchemy import insert, inspect, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.db import create_engine
from netscanner.migrate import alembic_config, upgrade
from netscanner.store.models import (
    agent_restarts,
    collection_runs,
    devices,
    interface_samples,
    interfaces,
    monitored_interfaces,
    snmp_queries,
)

from .conftest import TestDatabase, fresh_database

pytestmark = pytest.mark.db

T0 = datetime(2026, 11, 26, 9, 0, tzinfo=UTC)
POLLING_TABLES = {"monitored_interfaces", "interface_samples", "agent_restarts"}
# Going down to 0005 also undoes 0008 (add-sflow-analysis).
SFLOW_TABLES = {
    "flow_receptions",
    "traffic_interface_aggregates",
    "traffic_top_aggregates",
    "sflow_counter_samples",
    "flow_drops",
}
C32, C64 = 2**32 - 1, 2**64 - 1


# --- Upgrade and downgrade ------------------------------------------------------------


async def _schema(settings) -> dict[str, set[str]]:
    engine = create_engine(settings)
    try:
        async with engine.connect() as conn:

            def read(c) -> dict[str, set[str]]:
                inspector = inspect(c)
                return {
                    "tables": set(inspector.get_table_names()),
                    "snmp_queries_unique": {
                        u["name"] for u in inspector.get_unique_constraints("snmp_queries")
                    },
                    "collection_runs_indexes": {
                        i["name"] for i in inspector.get_indexes("collection_runs")
                    },
                }

            return await conn.run_sync(read)
    finally:
        await engine.dispose()


def test_migration_0006_upgrade_and_downgrade(test_db: TestDatabase) -> None:
    with fresh_database(test_db) as settings:
        assert upgrade(settings) == 0
        head = asyncio.run(_schema(settings))
        assert POLLING_TABLES <= head["tables"]
        assert "uq_snmp_queries_id_run_id" in head["snmp_queries_unique"]
        assert "uq_collection_runs_one_active_polling" in head["collection_runs_indexes"]

        command.downgrade(alembic_config(settings), "0005")
        down = asyncio.run(_schema(settings))
        host_tables = {"fdb_entries", "fdb_attempts", "aggregate_members"}  # 0010
        assert down["tables"] == head["tables"] - POLLING_TABLES - SFLOW_TABLES - host_tables
        assert "uq_snmp_queries_id_run_id" not in down["snmp_queries_unique"]
        assert "uq_collection_runs_one_active_polling" not in down["collection_runs_indexes"]
        # What 0004 and 0005 created is still there.
        assert "uq_collection_runs_one_active_discovery" in down["collection_runs_indexes"]
        assert {"admin_account", "sessions", "snmp_credentials"} <= down["tables"]

        assert upgrade(settings) == 0
        assert asyncio.run(_schema(settings)) == head


# --- Fixture: two devices, interfaces, a discovery run and a polling run ---------------


async def _query(conn, run: int, device: int, mib_object: str) -> int:
    return await conn.scalar(
        insert(snmp_queries)
        .values(
            run_id=run, target_address="10.99.0.2", device_id=device, mib_object=mib_object,
            operation="get", snmp_version="2c", outcome="ok", row_count=1, request_count=1,
            started_at=T0, duration_ms=5,
        )
        .returning(snmp_queries.c.id)
    )  # fmt: skip


async def _run(conn, kind: str, status: str) -> int:
    started = None if status == "pending" else T0
    finished = T0 if status in ("completed", "failed", "interrupted") else None
    return await conn.scalar(
        insert(collection_runs)
        .values(
            kind=kind, status=status, requested_at=T0, started_at=started,
            finished_at=finished, parameters={},
        )
        .returning(collection_runs.c.id)
    )  # fmt: skip


@pytest.fixture
async def ids(engine: AsyncEngine) -> dict[str, int]:
    found: dict[str, int] = {}
    async with engine.begin() as conn:
        found["discovery"] = await _run(conn, "discovery", "running")
        found["polling"] = await _run(conn, "polling", "running")
        found["old_polling"] = await _run(conn, "polling", "completed")
        for name in ("dev1", "dev2"):
            found[name] = await conn.scalar(insert(devices).values().returning(devices.c.id))
        found["q_disc1"] = await _query(conn, found["discovery"], found["dev1"], "IF-MIB::ifXTable")
        found["q_disc2"] = await _query(conn, found["discovery"], found["dev2"], "IF-MIB::ifTable")
        for name, dev, if_index, q in (
            ("if1", "dev1", 1, "q_disc1"),
            ("if2", "dev1", 2, "q_disc1"),
            ("if3", "dev2", 1, "q_disc2"),
        ):
            found[name] = await conn.scalar(
                insert(interfaces)
                .values(
                    device_id=found[dev], if_index=if_index, base_origin="observed",
                    base_first_seen_at=T0, base_first_query_id=found[q],
                    base_last_seen_at=T0, base_last_query_id=found[q],
                )
                .returning(interfaces.c.id)
            )  # fmt: skip
        found["qp1"] = await _query(
            conn, found["polling"], found["dev1"], "NETSCANNER::ifCounters64"
        )
        found["qp2"] = await _query(
            conn, found["polling"], found["dev2"], "NETSCANNER::ifCounters32"
        )
        found["qp_old"] = await _query(
            conn, found["old_polling"], found["dev1"], "NETSCANNER::ifCounters64"
        )
        for name, interface, device in (("s1", "if1", "dev1"), ("s3", "if3", "dev2")):
            found[name] = await conn.scalar(
                insert(monitored_interfaces)
                .values(interface_id=found[interface], device_id=found[device], selected_at=T0)
                .returning(monitored_interfaces.c.id)
            )
    return found


def sample(ids: dict[str, int], **overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "run_id": ids["polling"], "query_id": ids["qp1"], "device_id": ids["dev1"],
        "interface_id": ids["if1"], "selection_id": ids["s1"], "sampled_at": T0,
        "sys_uptime": 123456, "counter_width": 64, "in_octets": 10, "out_octets": 20,
        "in_errors": 0, "out_errors": 0, "in_discards": 0, "out_discards": 0,
        "oper_status": 1, "discontinuity_time": 0, "speed_bps": 10**9, "if_type": 6,
        "speed_query_id": ids["q_disc1"], "status": "ok",
    }  # fmt: skip
    row.update(overrides)
    return row


async def insert_sample(engine: AsyncEngine, row: dict[str, object]) -> int:
    async with engine.begin() as conn:
        return await conn.scalar(
            insert(interface_samples).values(**row).returning(interface_samples.c.id)
        )


async def refused(engine: AsyncEngine, constraint: str, statement) -> None:
    async with engine.begin() as conn:
        with pytest.raises(IntegrityError, match=constraint):
            await conn.execute(statement)


# --- Runs ---------------------------------------------------------------------------------


async def test_second_active_polling_run_refused_while_discovery_runs(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    # The fixture already has a running discovery run and a running polling run.
    async with engine.begin() as conn:
        with pytest.raises(IntegrityError, match="uq_collection_runs_one_active_polling"):
            await _run(conn, "polling", "pending")
    # The polling run does not count for the discovery rule, nor the other way round.
    async with engine.begin() as conn:
        await conn.execute(
            update(collection_runs)
            .where(collection_runs.c.id == ids["polling"])
            .values(status="completed", finished_at=T0)
        )
        await _run(conn, "polling", "pending")  # accepted while discovery still runs
        with pytest.raises(IntegrityError, match="uq_collection_runs_one_active_discovery"):
            await _run(conn, "discovery", "pending")


async def test_query_id_and_run_id_are_unique_together(engine: AsyncEngine, ids: dict) -> None:
    async with engine.connect() as conn:
        found = await conn.scalar(
            text("SELECT count(*) FROM pg_constraint WHERE conname = 'uq_snmp_queries_id_run_id'")
        )
    assert found == 1


# --- Selections ---------------------------------------------------------------------------


async def test_selection_whose_device_differs_from_its_interface_refused(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    await refused(
        engine,
        "fk_monitored_interfaces_interface_id",
        insert(monitored_interfaces).values(
            interface_id=ids["if2"], device_id=ids["dev2"], selected_at=T0
        ),
    )


async def test_second_active_selection_of_one_interface_refused(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    await refused(
        engine,
        "uq_monitored_interfaces_one_active",
        insert(monitored_interfaces).values(
            interface_id=ids["if1"], device_id=ids["dev1"], selected_at=T0
        ),
    )
    # Once the period ends, the interface can be selected again: a new row, a new id.
    async with engine.begin() as conn:
        await conn.execute(
            update(monitored_interfaces)
            .where(monitored_interfaces.c.id == ids["s1"])
            .values(ended_at=T0 + timedelta(hours=1))
        )
        again = await conn.scalar(
            insert(monitored_interfaces)
            .values(
                interface_id=ids["if1"], device_id=ids["dev1"],
                selected_at=T0 + timedelta(days=3),
            )
            .returning(monitored_interfaces.c.id)
        )  # fmt: skip
    assert again != ids["s1"]


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"counter_width": 16}, "ck_monitored_interfaces_counter_width"),
        ({"ended_at": T0 - timedelta(seconds=1)}, "ck_monitored_interfaces_period"),
    ],
)
async def test_selection_rules(
    engine: AsyncEngine, ids: dict[str, int], values: dict, constraint: str
) -> None:
    await refused(
        engine,
        constraint,
        insert(monitored_interfaces).values(
            interface_id=ids["if2"], device_id=ids["dev1"], selected_at=T0, **values
        ),
    )


# --- Samples ------------------------------------------------------------------------------


async def test_valid_samples_accepted(engine: AsyncEngine, ids: dict[str, int]) -> None:
    await insert_sample(engine, sample(ids))
    await insert_sample(
        engine,
        sample(ids, in_octets=C64, out_octets=0),  # Counter64 maximum
    )
    await insert_sample(
        engine,
        sample(ids, counter_width=32, in_octets=C32, discontinuity_time=None, status="partial"),
    )
    await insert_sample(
        engine,
        sample(
            ids, status="not_available", in_octets=None, out_octets=None, in_errors=None,
            out_errors=None, in_discards=None, out_discards=None, oper_status=None,
            discontinuity_time=None,
        ),
    )  # fmt: skip


async def test_sample_whose_device_differs_from_its_query_refused(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    # A sample of lab-sw-02's interface referencing a query sent to lab-sw-01.
    await refused(
        engine,
        "fk_interface_samples_query_device",
        insert(interface_samples).values(
            **sample(ids, query_id=ids["qp1"], device_id=ids["dev2"], interface_id=ids["if3"],
                     selection_id=ids["s3"], speed_query_id=None)
        ),
    )  # fmt: skip


async def test_sample_whose_run_differs_from_its_query_refused(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    # A sample of one polling run referencing a query of another run.
    await refused(
        engine,
        "fk_interface_samples_query_run",
        insert(interface_samples).values(**sample(ids, query_id=ids["qp_old"])),
    )


async def test_sample_whose_selection_belongs_to_another_interface_refused(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    await refused(
        engine,
        "fk_interface_samples_selection",
        insert(interface_samples).values(**sample(ids, selection_id=ids["s3"])),
    )


async def test_sample_whose_interface_belongs_to_another_device_refused(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    await refused(
        engine,
        "fk_interface_samples_interface_id",
        insert(interface_samples).values(
            **sample(ids, interface_id=ids["if3"], selection_id=ids["s3"])
        ),
    )


async def test_speed_query_of_another_device_refused(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    await refused(
        engine,
        "fk_interface_samples_speed_query",
        insert(interface_samples).values(**sample(ids, speed_query_id=ids["q_disc2"])),
    )


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"counter_width": 32, "in_octets": C32 + 1}, "ck_interface_samples_octets_range"),
        ({"in_octets": C64 + 1}, "ck_interface_samples_octets_range"),
        ({"out_octets": -1}, "ck_interface_samples_octets_range"),
        ({"in_errors": C32 + 1}, "ck_interface_samples_events_range"),
        ({"out_discards": -1}, "ck_interface_samples_events_range"),
        ({"sys_uptime": C32 + 1}, "ck_interface_samples_timeticks_range"),
        ({"discontinuity_time": -1}, "ck_interface_samples_timeticks_range"),
        ({"oper_status": 8}, "ck_interface_samples_oper_status"),
        ({"oper_status": 0}, "ck_interface_samples_oper_status"),
        ({"counter_width": 16}, "ck_interface_samples_counter_width"),
        ({"status": "stale"}, "ck_interface_samples_status"),
        ({"speed_bps": -1}, "ck_interface_samples_speed"),
        ({"discontinuity_time": None}, "ck_interface_samples_ok_complete"),
        ({"status": "not_available"}, "ck_interface_samples_not_available_empty"),
    ],
)
async def test_sample_values_out_of_range_refused(
    engine: AsyncEngine, ids: dict[str, int], values: dict, constraint: str
) -> None:
    await refused(engine, constraint, insert(interface_samples).values(**sample(ids, **values)))


# --- Agent restarts -----------------------------------------------------------------------


def restart(ids: dict[str, int], **overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "device_id": ids["dev1"], "detected_at": T0, "run_id": ids["polling"],
        "query_id": ids["qp1"],
        "interfaces": [{"interface_id": ids["if1"], "if_index": 1, "if_name": "ge-0/0/0",
                        "if_descr": "ge-0/0/0"}],
    }  # fmt: skip
    row.update(overrides)
    return row


async def test_restart_recorded_then_checked(engine: AsyncEngine, ids: dict[str, int]) -> None:
    async with engine.begin() as conn:
        restart_id = await conn.scalar(
            insert(agent_restarts).values(**restart(ids)).returning(agent_restarts.c.id)
        )
        await conn.execute(
            update(agent_restarts)
            .where(agent_restarts.c.id == restart_id)
            .values(
                checked_at=T0 + timedelta(hours=1), if_table_query_id=ids["q_disc1"],
                if_xtable_query_id=ids["q_disc1"], results={str(ids["if1"]): "same"},
            )
        )  # fmt: skip


@pytest.mark.parametrize(
    ("values", "constraint"),
    [
        ({"device_id": "dev2"}, "fk_agent_restarts_query_device"),
        ({"query_id": "qp_old"}, "fk_agent_restarts_query_run"),
        (
            {"checked_at": T0, "if_table_query_id": "q_disc1"},
            "ck_agent_restarts_checked_with_results",
        ),
        ({"checked_at": T0, "results": {"1": "same"}}, "ck_agent_restarts_check_sources"),
        (
            {"checked_at": T0, "results": {"1": "same"}, "if_table_query_id": "q_disc2"},
            "fk_agent_restarts_if_table_query",
        ),
    ],
)
async def test_restart_rules(
    engine: AsyncEngine, ids: dict[str, int], values: dict, constraint: str
) -> None:
    resolved = {k: ids[v] if isinstance(v, str) and v in ids else v for k, v in values.items()}
    await refused(engine, constraint, insert(agent_restarts).values(**restart(ids, **resolved)))

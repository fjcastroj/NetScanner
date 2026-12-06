# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Migration 0010 and its constraints (add-host-location task 3.1, design D3, D16, D17).

Each refused row names the constraint expected to refuse it, so a failure
shows which rule the database no longer enforces.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

import pytest
from alembic import command
from sqlalchemy import insert, inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.db import create_engine
from netscanner.migrate import alembic_config, upgrade
from netscanner.store.models import (
    FDB_ATTEMPT_STATUSES,
    aggregate_members,
    collection_runs,
    devices,
    fdb_attempts,
    fdb_entries,
    interfaces,
    snmp_queries,
)

from .conftest import TestDatabase, fresh_database

pytestmark = pytest.mark.db

T0 = datetime(2026, 12, 6, 9, 0, tzinfo=UTC)
HOST_TABLES = {"fdb_entries", "fdb_attempts", "aggregate_members"}
IP_MAC_INDEXES = {"ix_ip_mac_entries_mac_address", "ix_ip_mac_entries_ip_address"}
MAC = "02:00:00:aa:10:01"


# --- Upgrade and downgrade ------------------------------------------------------------


async def _schema(settings) -> dict[str, object]:
    engine = create_engine(settings)
    try:
        async with engine.connect() as conn:

            def read(c) -> dict[str, object]:
                inspector = inspect(c)
                return {
                    "tables": set(inspector.get_table_names()),
                    "ip_mac_indexes": {i["name"] for i in inspector.get_indexes("ip_mac_entries")},
                }

            schema = await conn.run_sync(read)
            if "fdb_entries" in schema["tables"]:
                # The key treats a missing filtering database as one value (D3).
                schema["nulls_not_distinct"] = await conn.scalar(
                    text(
                        "SELECT indnullsnotdistinct FROM pg_index JOIN pg_class"
                        " ON pg_class.oid = pg_index.indexrelid"
                        " WHERE relname = 'uq_fdb_entries_device_id_fdb_id_mac_address_bridge_port'"
                    )
                )
            return schema
    finally:
        await engine.dispose()


def test_migration_0010_upgrade_and_downgrade(test_db: TestDatabase) -> None:
    with fresh_database(test_db) as settings:
        assert upgrade(settings) == 0
        head = asyncio.run(_schema(settings))
        assert HOST_TABLES <= head["tables"]
        assert IP_MAC_INDEXES <= head["ip_mac_indexes"]
        assert head["nulls_not_distinct"] is True

        command.downgrade(alembic_config(settings), "0009")
        down = asyncio.run(_schema(settings))
        assert down["tables"] == head["tables"] - HOST_TABLES
        assert not IP_MAC_INDEXES & down["ip_mac_indexes"]
        assert {"ip_mac_entries", "flow_receptions", "interface_samples"} <= down["tables"]

        assert upgrade(settings) == 0
        assert asyncio.run(_schema(settings)) == head


# --- Fixture: two runs, two devices, their queries and interfaces ---------------------


async def _query(conn, run: int, device: int, mib_object: str) -> int:
    return await conn.scalar(
        insert(snmp_queries)
        .values(
            run_id=run, target_address="10.99.0.2", device_id=device, mib_object=mib_object,
            operation="walk", snmp_version="2c", outcome="ok", row_count=1, request_count=1,
            started_at=T0, duration_ms=5,
        )
        .returning(snmp_queries.c.id)
    )  # fmt: skip


@pytest.fixture
async def ids(engine: AsyncEngine) -> dict[str, int]:
    found: dict[str, int] = {}
    async with engine.begin() as conn:
        for name in ("run1", "run2"):
            found[name] = await conn.scalar(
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
        for name in ("dev1", "dev2"):
            found[name] = await conn.scalar(insert(devices).values().returning(devices.c.id))
        fdb = "Q-BRIDGE-MIB::dot1qTpFdbTable"
        found["q1"] = await _query(conn, found["run1"], found["dev1"], fdb)
        found["q2"] = await _query(conn, found["run1"], found["dev2"], fdb)
        found["q1_run2"] = await _query(conn, found["run2"], found["dev1"], fdb)
        found["q_stack1"] = await _query(conn, found["run1"], found["dev1"], "IF-MIB::ifStackTable")
        for name, dev, if_index in (("if1", "dev1", 1), ("if2", "dev1", 2), ("if3", "dev2", 1)):
            q = found["q1"] if dev == "dev1" else found["q2"]
            found[name] = await conn.scalar(
                insert(interfaces)
                .values(
                    device_id=found[dev], if_index=if_index, base_origin="observed",
                    base_first_seen_at=T0, base_first_query_id=q,
                    base_last_seen_at=T0, base_last_query_id=q,
                )
                .returning(interfaces.c.id)
            )  # fmt: skip
    return found


def _seen(prefix: str, query: int) -> dict[str, object]:
    return {
        f"{prefix}origin": "observed",
        f"{prefix}first_seen_at": T0,
        f"{prefix}first_query_id": query,
        f"{prefix}last_seen_at": T0,
        f"{prefix}last_query_id": query,
    }


def fdb_row(ids: dict[str, int], **overrides: object) -> dict[str, object]:
    """A Q-BRIDGE entry of dev1 with its three translations made."""
    row: dict[str, object] = {
        "device_id": ids["dev1"], "fdb_id": 3, "mac_address": MAC, "bridge_port": 2,
        "if_index": 1, "interface_id": ids["if1"], "vlan_id": 10,
        "port_if_index": 1, "port_interface_id": ids["if1"],
        **_seen("entry_", ids["q1"]), **_seen("port_map_", ids["q1"]),
        **_seen("vlan_map_", ids["q1"]), **_seen("stack_map_", ids["q_stack1"]),
    }  # fmt: skip
    row.update(overrides)
    return row


async def add(engine: AsyncEngine, table, row: dict[str, object]) -> int:
    async with engine.begin() as conn:
        return await conn.scalar(insert(table).values(**row).returning(table.c.id))


async def refused(engine: AsyncEngine, constraint: str, table, row: dict[str, object]) -> None:
    async with engine.begin() as conn:
        with pytest.raises(IntegrityError, match=constraint):
            await conn.execute(insert(table).values(**row))


# --- fdb_entries ----------------------------------------------------------------------


async def test_entries_from_both_forwarding_tables_accepted(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    await add(engine, fdb_entries, fdb_row(ids))
    # BRIDGE-MIB: no filtering database, no VLAN, the stack table not available.
    bridge = fdb_row(
        ids, device_id=ids["dev2"], fdb_id=None, interface_id=ids["if3"], vlan_id=None,
        vlan_failure="bridge_mib", port_interface_id=ids["if3"],
        stack_failure="stack_table_unavailable",
        **_seen("entry_", ids["q2"]), **_seen("port_map_", ids["q2"]),
        **_seen("vlan_map_", ids["q2"]), **_seen("stack_map_", ids["q2"]),
    )  # fmt: skip
    await add(engine, fdb_entries, bridge)
    # A translation not made keeps the entry, without its value.
    unmapped = fdb_row(
        ids, mac_address="02:00:00:aa:10:02", bridge_port=0, if_index=None, interface_id=None,
        port_failure="bridge_port_zero", port_if_index=None, port_interface_id=None,
    )  # fmt: skip
    await add(engine, fdb_entries, unmapped)


async def test_rows_that_differ_only_in_bridge_port_are_accepted(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    """A MAC address that moves to another port of the same switch keeps both rows (D3)."""
    await add(engine, fdb_entries, fdb_row(ids, bridge_port=2))
    await add(engine, fdb_entries, fdb_row(ids, bridge_port=3, if_index=2, interface_id=ids["if2"]))
    async with engine.connect() as conn:
        assert await conn.scalar(text("SELECT count(*) FROM fdb_entries")) == 2


@pytest.mark.parametrize("fdb_id", [3, None])
async def test_repeated_entry_refused_even_without_filtering_database(
    engine: AsyncEngine, ids: dict[str, int], fdb_id: int | None
) -> None:
    await add(engine, fdb_entries, fdb_row(ids, fdb_id=fdb_id, vlan_id=None))
    await refused(
        engine,
        "uq_fdb_entries_device_id_fdb_id_mac_address_bridge_port",
        fdb_entries,
        fdb_row(ids, fdb_id=fdb_id, vlan_id=None),
    )


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({"fdb_id": -1}, "ck_fdb_entries_fdb_id"),
        ({"fdb_id": 4294967296}, "ck_fdb_entries_fdb_id"),
        ({"bridge_port": -1}, "ck_fdb_entries_bridge_port"),
        ({"bridge_port": 65536}, "ck_fdb_entries_bridge_port"),
        ({"if_index": 0}, "ck_fdb_entries_if_index"),
        ({"port_if_index": 0}, "ck_fdb_entries_port_if_index"),
        ({"vlan_id": 0}, "ck_fdb_entries_vlan_id"),
        ({"vlan_id": 4095}, "ck_fdb_entries_vlan_id"),
        ({"interface_id": None, "port_failure": "guessed"}, "ck_fdb_entries_port_failure"),
        ({"vlan_id": None, "vlan_failure": "guessed"}, "ck_fdb_entries_vlan_failure"),
        ({"stack_failure": "guessed"}, "ck_fdb_entries_stack_failure"),
        ({"port_failure": "interface_unknown"}, "ck_fdb_entries_port_value_or_failure"),
        ({"vlan_failure": "fdb_id_shared"}, "ck_fdb_entries_vlan_value_or_failure"),
        ({"port_map_origin": "inferred"}, "ck_fdb_entries_port_map_inferred"),
        ({"stack_map_last_seen_at": None}, "ck_fdb_entries_stack_map_all_or_none"),
        ({"entry_origin": None}, "entry_origin"),
    ],
)
async def test_invalid_entries_refused(
    engine: AsyncEngine, ids: dict[str, int], overrides: dict[str, object], constraint: str
) -> None:
    await refused(engine, constraint, fdb_entries, fdb_row(ids, **overrides))


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({"interface_id": "if3"}, "fk_fdb_entries_interface_id"),
        ({"port_interface_id": "if3"}, "fk_fdb_entries_port_interface_id"),
        ({"entry_last_query_id": "q2"}, "fk_fdb_entries_entry_last_query"),
        ({"stack_map_first_query_id": "q2"}, "fk_fdb_entries_stack_map_first_query"),
    ],
)
async def test_references_to_another_device_refused(
    engine: AsyncEngine, ids: dict[str, int], overrides: dict[str, str], constraint: str
) -> None:
    row = fdb_row(ids, **{column: ids[name] for column, name in overrides.items()})
    await refused(engine, constraint, fdb_entries, row)


# --- fdb_attempts ---------------------------------------------------------------------


def attempt(ids: dict[str, int], status: str, **overrides: object) -> dict[str, object]:
    needs_query = status in ("complete", "partial", "error", "not_available", "no_response")
    row: dict[str, object] = {
        "run_id": ids["run1"],
        "device_id": ids["dev1"],
        "status": status,
        "query_id": ids["q1"] if needs_query else None,
        "detail": "datagram_budget" if status == "skipped" else None,
        "recorded_at": T0,
    }
    row.update(overrides)
    return row


@pytest.mark.parametrize("status", FDB_ATTEMPT_STATUSES)
async def test_every_attempt_status_accepted(
    engine: AsyncEngine, ids: dict[str, int], status: str
) -> None:
    await add(engine, fdb_attempts, attempt(ids, status))


async def test_no_response_without_a_query_accepted(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    """A device that did not answer the run has no forwarding-table query (D17)."""
    await add(engine, fdb_attempts, attempt(ids, "no_response", query_id=None))


async def test_error_without_a_query_needs_a_detail(
    engine: AsyncEngine, ids: dict[str, int]
) -> None:
    """An isolated failure before the forwarding walk (D17): error, no query, a fixed code."""
    await add(engine, fdb_attempts, attempt(ids, "error", query_id=None, detail="exception"))


async def test_one_attempt_per_run_and_device(engine: AsyncEngine, ids: dict[str, int]) -> None:
    await add(engine, fdb_attempts, attempt(ids, "complete"))
    await refused(engine, "uq_fdb_attempts_run_id_device_id", fdb_attempts, attempt(ids, "partial"))
    # Another run of the same device is another attempt.
    await add(
        engine, fdb_attempts, attempt(ids, "complete", run_id=ids["run2"], query_id=ids["q1_run2"])
    )


@pytest.mark.parametrize(
    ("status", "overrides", "constraint"),
    [
        ("guessed", {}, "ck_fdb_attempts_status"),
        ("complete", {"query_id": None}, "ck_fdb_attempts_query_required"),
        ("partial", {"query_id": None}, "ck_fdb_attempts_query_required"),
        ("not_available", {"query_id": None}, "ck_fdb_attempts_query_required"),
        ("skipped", {"query_id": "q1"}, "ck_fdb_attempts_no_query"),
        ("not_bridge", {"query_id": "q1"}, "ck_fdb_attempts_no_query"),
        ("skipped", {"detail": None}, "ck_fdb_attempts_skip_detail"),
        ("error", {"query_id": None, "detail": None}, "ck_fdb_attempts_error_detail"),
        ("complete", {"query_id": "q2"}, "fk_fdb_attempts_query_device"),
        ("complete", {"query_id": "q1_run2"}, "fk_fdb_attempts_query_run"),
    ],
)
async def test_invalid_attempts_refused(
    engine: AsyncEngine,
    ids: dict[str, int],
    status: str,
    overrides: dict[str, object],
    constraint: str,
) -> None:
    resolved = {
        key: ids[value] if key == "query_id" and isinstance(value, str) else value
        for key, value in overrides.items()
    }
    await refused(engine, constraint, fdb_attempts, attempt(ids, status, **resolved))


# --- aggregate_members ----------------------------------------------------------------


def member(ids: dict[str, int], **overrides: object) -> dict[str, object]:
    row: dict[str, object] = {
        "device_id": ids["dev1"],
        "aggregate_interface_id": ids["if1"],
        "member_if_index": 2,
        "member_interface_id": ids["if2"],
        **_seen("", ids["q_stack1"]),
    }
    row.update(overrides)
    return row


async def test_aggregate_members_accepted(engine: AsyncEngine, ids: dict[str, int]) -> None:
    await add(engine, aggregate_members, member(ids))
    # A member whose ifIndex is not an interface of the device is kept without it.
    await add(engine, aggregate_members, member(ids, member_if_index=9, member_interface_id=None))


@pytest.mark.parametrize(
    ("overrides", "constraint"),
    [
        ({}, "uq_aggregate_members_member"),
        ({"member_if_index": 0}, "ck_aggregate_members_member_if_index"),
        ({"aggregate_interface_id": "if3"}, "fk_aggregate_members_aggregate_interface_id"),
        ({"member_interface_id": "if3"}, "fk_aggregate_members_member_interface_id"),
        ({"last_query_id": "q2"}, "fk_aggregate_members_member_last_query"),
        ({"origin": None}, "origin"),
    ],
)
async def test_invalid_members_refused(
    engine: AsyncEngine, ids: dict[str, int], overrides: dict[str, object], constraint: str
) -> None:
    await add(engine, aggregate_members, member(ids))
    resolved = {k: ids[v] if isinstance(v, str) else v for k, v in overrides.items()}
    # Another member, except for the repeated one, which is the same row again.
    row = member(ids, **{"member_if_index": 3, **resolved}) if overrides else member(ids)
    await refused(engine, constraint, aggregate_members, row)

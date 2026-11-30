# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Migration 0007: remote system description of neighbour entries (add-device-neighbors D12)."""

from __future__ import annotations

import asyncio

import pytest
from alembic import command
from sqlalchemy import inspect, text

from netscanner.core.db import create_engine
from netscanner.migrate import alembic_config, upgrade
from netscanner.store.service import Store

from .conftest import TestDatabase, fresh_database
from .store_lab import Lab

pytestmark = pytest.mark.db


async def _store_entry(settings) -> None:
    engine = create_engine(settings)
    try:
        lab = Lab(Store(engine), engine)
        await lab.run()
        device = await lab.device()
        rem = await lab.query("LLDP-MIB::lldpRemTable", device=device)
        await lab.store.store_neighbors(
            rem,
            device,
            [
                {
                    "local_port_num": 1,
                    "remote_index": 1,
                    "remote_sys_name": "lab-sw-02",
                    "remote_sys_desc": "lab-sw-02, synthetic lab device",
                }
            ],
        )
    finally:
        await engine.dispose()


async def _read(settings) -> tuple[set[str], dict]:
    engine = create_engine(settings)
    try:
        async with engine.connect() as conn:
            columns = await conn.run_sync(
                lambda c: {col["name"] for col in inspect(c).get_columns("neighbor_entries")}
            )
            store = Store(engine)
            device = await conn.scalar(text("SELECT min(id) FROM devices"))
        if "remote_sys_desc" not in columns:
            return columns, {}
        (entry,) = await store.read_neighbors(device)
        group = entry.groups["entry"]
        return columns, {
            "value": group.values["remote_sys_desc"],
            "state": group.field_state("remote_sys_desc"),
            "name": group.values["remote_sys_name"],
        }
    finally:
        await engine.dispose()


def test_migration_0007_upgrade_and_downgrade(test_db: TestDatabase) -> None:
    with fresh_database(test_db) as settings:
        assert upgrade(settings) == 0
        asyncio.run(_store_entry(settings))
        columns, head = asyncio.run(_read(settings))
        assert "remote_sys_desc" in columns
        assert head == {
            "value": "lab-sw-02, synthetic lab device",
            "state": "value",
            "name": "lab-sw-02",
        }

        command.downgrade(alembic_config(settings), "0006")
        columns, _ = asyncio.run(_read(settings))
        assert "remote_sys_desc" not in columns

        # An entry stored before 0007 never retrieved the description: unknown, not absent.
        assert upgrade(settings) == 0
        _, again = asyncio.run(_read(settings))
        assert again == {"value": None, "state": "unknown", "name": "lab-sw-02"}

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Registry names, settings and credential retention of interface polling.

Tasks 1.2, 1.3 and 1.4 of add-interface-polling (design D4, D8, D12).
"""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from sqlalchemy import insert, select, update
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings, format_validation_error
from netscanner.credential_store import CredentialService, delete_unused_credentials
from netscanner.snmp.tables import TABLES
from netscanner.store import registry
from netscanner.store.models import collection_runs, snmp_credentials
from netscanner.store.registry import Origin

from .conftest import Canaries, make_settings

POLLING_NAMES = {"NETSCANNER::ifCounters64", "NETSCANNER::ifCounters32"}


# --- 1.2 registry -------------------------------------------------------------------------


def test_polling_query_names_are_accepted() -> None:
    assert registry.POLLING_QUERIES == POLLING_NAMES
    for name in POLLING_NAMES:
        assert registry.check_mib_object(name) == name


def test_inventory_source_lists_do_not_include_the_polling_names() -> None:
    inventory_lists = {
        "MIB_OBJECTS": registry.MIB_OBJECTS,
        "ADDRESS_TABLES": registry.ADDRESS_TABLES,
        "IP_MAC_TABLES": registry.IP_MAC_TABLES,
        "NEIGHBOR_TABLES": set(registry.NEIGHBOR_TABLES),
        "snmp.tables.TABLES": set(TABLES),
    }
    for name, values in inventory_lists.items():
        assert not POLLING_NAMES & set(values), name


@pytest.mark.parametrize(
    ("name", "origin"),
    [
        ("counter-delta", Origin.OBSERVED),
        ("counter32-single-wrap", Origin.OBSERVED),
        ("counter32-minimum-increment", Origin.INFERRED),
    ],
)
def test_rate_methods_registered(name: str, origin: Origin) -> None:
    method = registry.get_method(name)
    assert method.origin is origin
    assert method.version == 1
    assert method.description and method.assumptions


# --- 1.3 settings -------------------------------------------------------------------------

BOUNDS = {
    "monitor_interval": (60, 3600),
    "monitor_max_interfaces": (1, 1000),
    "monitor_max_varbinds": (9, 60),
    "monitor_max_datagrams": (1, 50000),
}


def test_monitor_defaults(canaries: Canaries) -> None:
    settings = make_settings(canaries)
    assert settings.monitor_interval == 300
    assert settings.monitor_max_interfaces == 100
    assert settings.monitor_max_varbinds == 33
    assert settings.monitor_max_datagrams == 2000
    assert settings.monitor_retention == timedelta(days=7)


@pytest.mark.parametrize(
    ("field", "value"),
    [(f, v) for f, (low, high) in BOUNDS.items() for v in (low, high)]
    + [("monitor_retention", "P1D"), ("monitor_retention", "P90D")],
)
def test_each_bound_accepted(canaries: Canaries, field: str, value: object) -> None:
    make_settings(canaries, **{field: value})


@pytest.mark.parametrize(
    ("field", "value"),
    [(f, v) for f, (low, high) in BOUNDS.items() for v in (low - 1, high + 1)]
    + [("monitor_retention", "PT23H"), ("monitor_retention", "P91D")],
)
def test_out_of_range_refused_naming_the_variable_without_the_value(
    canaries: Canaries, field: str, value: object
) -> None:
    with pytest.raises(ValidationError) as exc:
        make_settings(canaries, **{field: value})
    [line] = format_validation_error(exc.value)
    assert line.startswith(f"configuration error: NETSCANNER_{field.upper()}:")
    assert str(value) not in line


def test_interval_from_the_environment_too_short(
    canaries: Canaries, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NETSCANNER_SECRET_KEY", canaries.secret_key)
    monkeypatch.setenv("NETSCANNER_DB_PASSWORD", canaries.db_password)
    monkeypatch.setenv("NETSCANNER_MONITOR_INTERVAL", "10")
    with pytest.raises(ValidationError) as exc:
        Settings()
    [line] = format_validation_error(exc.value)
    assert "NETSCANNER_MONITOR_INTERVAL" in line and "10" not in line


# --- 1.4 credentials referenced by polling runs -------------------------------------------


@pytest.mark.db
@pytest.mark.parametrize("status", ["pending", "running"])
async def test_credential_of_an_active_polling_run_is_kept(
    engine: AsyncEngine, store_settings: Settings, status: str
) -> None:
    service = CredentialService(engine, store_settings.secret_key.get_secret_value())
    old = await service.save({"version": "2c", "community": "lab-" + secrets.token_hex(6)})
    now = datetime.now(UTC)
    async with engine.begin() as conn:
        run = await conn.scalar(
            insert(collection_runs)
            .values(
                kind="polling", status=status, requested_at=now,
                started_at=None if status == "pending" else now,
                parameters={"credential_id": old},
            )
            .returning(collection_runs.c.id)
        )  # fmt: skip
    new = await service.save({"version": "2c", "community": "lab-" + secrets.token_hex(6)})

    async def ids() -> list[int]:
        async with engine.connect() as conn:
            return list(
                (await conn.execute(select(snmp_credentials.c.id).order_by("id"))).scalars()
            )

    assert await ids() == [old, new]  # kept while the polling run is active
    async with engine.begin() as conn:
        await conn.execute(
            update(collection_runs)
            .where(collection_runs.c.id == run)
            .values(status="completed", started_at=now, finished_at=now)
        )
        assert await delete_unused_credentials(conn) == 1
    assert await ids() == [new]

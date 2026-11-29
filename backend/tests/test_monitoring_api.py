# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The monitoring API against PostgreSQL and two scripted lab devices."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from pysnmp.proto import rfc1902
from sqlalchemy import text

from netscanner.core.config import Settings
from netscanner.store.monitoring import MONITORING_SELECTION_LOCK
from netscanner.store.service import Store

from . import test_polling_cycle
from .auth_helpers import api_client, create_admin, login
from .polling_run import UPTIME, rows
from .test_api_routes import fields
from .test_polling_cycle import B, Devices

pytestmark = pytest.mark.db
devices = test_polling_cycle.devices
secret_key = test_polling_cycle.secret_key


@pytest.fixture
async def client(devices: Devices, store_settings: Settings):
    await create_admin(devices.engine)
    with api_client(store_settings.model_copy(update={"monitor_max_interfaces": 2})) as test_client:
        login(test_client)
        yield test_client


def selection(client, interface_id: int, monitored: bool = True):
    return client.put(f"/api/interfaces/{interface_id}/monitoring", json={"monitored": monitored})


async def test_put_is_idempotent_and_preserves_the_counter_width(client, devices: Devices) -> None:
    interface_id = devices.a_if[1]
    assert selection(client, interface_id, False).status_code == 200
    assert not await rows(devices.engine, "SELECT id FROM monitored_interfaces")
    assert selection(client, interface_id).json() == {
        "interface_id": interface_id,
        "monitored": True,
    }
    await devices.cycle()
    [active] = await rows(devices.engine, "SELECT * FROM monitored_interfaces")
    assert active["counter_width"] == 64
    assert selection(client, devices.a_if[2]).status_code == 200  # the ceiling is full
    assert selection(client, interface_id).status_code == 200
    assert fields(selection(client, devices.b_if[1])) == {"monitored": "monitor_limit"}
    assert (
        await rows(
            devices.engine,
            "SELECT * FROM monitored_interfaces WHERE interface_id = :id",
            id=interface_id,
        )
    ) == [active]
    assert selection(client, interface_id, False).status_code == 200
    [ended] = await rows(
        devices.engine,
        "SELECT * FROM monitored_interfaces WHERE interface_id = :id",
        id=interface_id,
    )
    assert ended["ended_at"] is not None
    assert selection(client, interface_id, False).status_code == 200
    assert (
        await rows(
            devices.engine,
            "SELECT * FROM monitored_interfaces WHERE interface_id = :id",
            id=interface_id,
        )
    ) == [ended]

    assert selection(client, interface_id).status_code == 200
    [fresh] = await rows(
        devices.engine,
        "SELECT * FROM monitored_interfaces WHERE ended_at IS NULL AND interface_id = :id",
        id=interface_id,
    )
    assert fresh["id"] != ended["id"] and fresh["counter_width"] is None
    items = {row["interface_id"]: row for row in client.get("/api/monitoring").json()["items"]}
    assert items[interface_id]["status"] == "no_sample"


async def test_two_requests_cannot_both_take_the_last_slot(client, devices: Devices) -> None:
    assert selection(client, devices.a_if[1]).status_code == 200
    attempts = []
    try:
        async with devices.engine.begin() as conn:
            await conn.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": MONITORING_SELECTION_LOCK}
            )
            attempts = [
                asyncio.create_task(asyncio.to_thread(selection, client, interface_id))
                for interface_id in (devices.a_if[2], devices.b_if[1])
            ]
            async with asyncio.timeout(10):
                while True:
                    [waiting] = await rows(
                        devices.engine,
                        "SELECT count(*) AS total FROM pg_locks WHERE locktype = 'advisory'"
                        " AND NOT granted AND classid = :high AND objid = :low AND objsubid = 1",
                        high=MONITORING_SELECTION_LOCK >> 32,
                        low=MONITORING_SELECTION_LOCK & 0xFFFFFFFF,
                    )
                    if waiting["total"] == 2:  # both requests reached the same database lock
                        break
                    await asyncio.sleep(0.01)
    finally:
        replies = await asyncio.gather(*attempts)
    assert sorted(reply.status_code for reply in replies) == [200, 422]
    assert fields(next(reply for reply in replies if reply.status_code == 422)) == {
        "monitored": "monitor_limit",
    }
    assert (
        len(
            await rows(devices.engine, "SELECT id FROM monitored_interfaces WHERE ended_at IS NULL")
        )
        == 2
    )


def test_selection_validates_the_body_and_requires_csrf(client, devices: Devices) -> None:
    assert selection(client, 90_000_000).status_code == 404
    path = f"/api/interfaces/{devices.a_if[1]}/monitoring"
    assert "monitored" in fields(client.put(path, json={"monitored": "true"}))
    del client.headers["X-NetScanner-Request"]
    assert client.put(path, json={"monitored": True}).status_code == 403
    assert client.get("/api/monitoring").json() == {
        "items": [], "consecutive_overruns": 0, "max_interfaces": 2,
    }  # fmt: skip


async def test_monitoring_values_ages_and_overruns(client, devices: Devices) -> None:
    first, unsampled = devices.a_if[1], devices.b_if[1]
    assert selection(client, first).status_code == 200
    await devices.cycle()
    await devices.cycle()
    assert selection(client, unsampled).status_code == 200
    store = Store(devices.engine)
    overrun = await store.create_run("polling", {})
    await store.start_run(overrun)
    await store.finish_run(overrun, summary={"consecutive_overruns": 3})

    reply = client.get("/api/monitoring")
    assert reply.status_code == 200, reply.text
    assert reply.json()["consecutive_overruns"] == 3
    assert reply.json()["max_interfaces"] == 2  # NETSCANNER_MONITOR_MAX_INTERFACES
    items = {row["interface_id"]: row for row in reply.json()["items"]}
    current, empty = items[first], items[unsampled]
    assert current["interface_id"] == first and current["device_name"] == "sw-a"
    assert current["if_name"] and current["if_descr"] and current["speed_bps"] > 0
    assert current["status"] == "current" and current["counter_width"] == 64
    assert current["latest_sample_at"] and 0 <= current["sample_age_s"] < 900
    assert current["latest_rates"]["in_octets"]["origin"] == "observed"
    assert "flags" in current["latest_rates"]["in_octets"]
    assert current["latest_query"]["outcome"] == "ok"
    assert empty["interface_id"] == unsampled and empty["status"] == "no_sample"
    assert empty["latest_sample_at"] is None and empty["latest_rates"] is None
    assert current["latest_rate_gap"] is None

    async with devices.engine.begin() as conn:
        await conn.execute(
            text("UPDATE interface_samples SET sampled_at = sampled_at - interval '16 minutes'")
        )
    items = {row["interface_id"]: row for row in client.get("/api/monitoring").json()["items"]}
    assert items[first]["status"] == "not_current"


async def test_monitoring_tells_apart_gap_no_pair_not_current_and_no_sample(
    client, devices: Devices
) -> None:
    restarted, single, unsampled = devices.a_if[1], devices.b_if[1], devices.a_if[2]
    devices.a.behaviour.sequences[UPTIME] = [rfc1902.TimeTicks(8_640_000), rfc1902.TimeTicks(100)]
    assert selection(client, restarted).status_code == 200
    await devices.cycle()
    assert selection(client, single).status_code == 200
    await devices.cycle()  # sw-a restarted between its two samples; sw-b has one sample

    def view() -> dict[int, dict]:
        reply = client.get("/api/monitoring")
        assert reply.status_code == 200, reply.text
        return {row["interface_id"]: row for row in reply.json()["items"]}

    items = view()
    # 1. The latest pair is a gap: its reason, and no rate.
    gap = items[restarted]
    assert gap["status"] == "current" and gap["latest_rates"] is None
    assert gap["latest_rate_gap"]["reason"] == "agent_restart"
    assert gap["latest_rate_gap"]["end"] == gap["latest_sample_at"]
    # 2. One sample only: no pair yet, neither a rate nor a gap.
    alone = items[single]
    assert alone["status"] == "current" and alone["latest_sample_at"] is not None
    assert alone["latest_rates"] is None and alone["latest_rate_gap"] is None

    # 3. No sample in the active period.
    assert selection(client, single, False).status_code == 200
    assert selection(client, unsampled).status_code == 200
    empty = view()[unsampled]
    assert empty["status"] == "no_sample" and empty["latest_sample_at"] is None
    assert empty["latest_rates"] is None and empty["latest_rate_gap"] is None

    # 4. The latest sample is older than three intervals.
    async with devices.engine.begin() as conn:
        await conn.execute(
            text("UPDATE interface_samples SET sampled_at = sampled_at - interval '16 minutes'")
        )
    old = view()[restarted]
    assert old["status"] == "not_current" and old["sample_age_s"] > 900


async def test_rates_page_crosses_range_and_cursor_boundaries_with_gaps(
    client, devices: Devices
) -> None:
    interface_id = devices.b_if[1]
    assert selection(client, interface_id).status_code == 200
    store = Store(devices.engine)
    start = datetime.now(UTC) - timedelta(hours=1)
    timestamps = [start + timedelta(minutes=10 * index) for index in range(4)]
    sample_ids = []
    for index, sampled_at in enumerate(timestamps):
        cycle = await devices.cycle()
        async with devices.engine.begin() as conn:
            sample_id = await conn.scalar(
                text(
                    "UPDATE interface_samples SET sampled_at = :sampled_at, sys_uptime = :uptime,"
                    " discontinuity_time = 0, in_octets = :octets, out_octets = :octets,"
                    " in_errors = :counter, out_errors = :counter,"
                    " in_discards = :counter, out_discards = :counter"
                    " WHERE run_id = :run_id RETURNING id"
                ),
                {
                    "sampled_at": sampled_at,
                    "uptime": 100_000 + index * 60_000,
                    "octets": 100 + index * 100,
                    "counter": index,
                    "run_id": cycle.run_id,
                },
            )
            sample_ids.append(sample_id)

    dropped = await store.create_run("polling", await store.polling_parameters(cycle.run_id))
    await store.start_run(dropped)
    [device] = await rows(
        devices.engine, "SELECT device_id FROM interfaces WHERE id = :id", id=interface_id
    )
    gap_time = timestamps[1] + timedelta(minutes=1)
    query_id = await store.record_query(
        {
            "run_id": dropped,
            "device_id": device["device_id"],
            "target_address": B,
            "mib_object": "NETSCANNER::ifCounters32",
            "operation": "get",
            "snmp_version": "2c",
            "outcome": "no_response",
            "row_count": 0,
            "request_count": 1,
            "started_at": gap_time,
            "duration_ms": 1,
        }
    )
    await store.finish_run(dropped)

    path = f"/api/interfaces/{interface_id}/rates"
    params = {"from": timestamps[1].isoformat(), "to": timestamps[-1].isoformat(), "limit": 1}
    cursor = None
    pages = []
    for _ in range(4):
        page = client.get(path, params={**params, **({"cursor": cursor} if cursor else {})})
        assert page.status_code == 200, page.text
        [item] = page.json()["items"]
        pages.append(item)
        cursor = page.json()["next_cursor"]
        if len(pages) == 1:
            assert cursor
            changed = ("A" if cursor[0] != "A" else "B") + cursor[1:]
            assert "cursor" in fields(client.get(path, params={**params, "cursor": changed}))
            assert "cursor" in fields(
                client.get(
                    path,
                    params={**params, "from": start.isoformat(), "cursor": cursor},
                )
            )
    assert cursor is None
    assert [item["sample_ids"] for item in (pages[0], *pages[2:])] == [
        [sample_ids[0], sample_ids[1]],
        [sample_ids[1], sample_ids[2]],
        [sample_ids[2], sample_ids[3]],
    ]
    assert pages[1]["reason"] == "no_response" and pages[1]["query_ids"] == [query_id]
    first = pages[0]
    assert first["interval_s"] == 600
    octets = first["in_octets"]
    assert octets["origin"] == "inferred" and "unreliable" in octets["flags"]
    assert octets["method"] == "counter32-minimum-increment" and first["query_ids"]
    for metric in ("in_errors", "out_errors", "in_discards", "out_discards"):
        assert first[metric]["increment"] == 1 and first[metric]["per_second"] == 1 / 600

    # Another interface on the same device was not selected in the failed cycle.
    other = client.get(f"/api/interfaces/{devices.b_if[2]}/rates", params=params)
    assert other.json() == {"items": [], "next_cursor": None}


def test_rates_require_zone_and_validate_the_range(client, devices: Devices) -> None:
    path = f"/api/interfaces/{devices.a_if[1]}/rates"
    params = {"from": "2026-01-07T10:00:00+01:00", "to": "2026-01-07T10:00:01Z"}
    assert client.get(path, params=params).status_code == 200
    for name in ("from", "to"):
        assert name in fields(client.get(path, params={**params, name: "2026-01-07T10:00:00"}))
    assert "from" in fields(client.get(path, params={**params, "from": "2025-12-01T00:00:00Z"}))
    assert "to" in fields(client.get(path, params={**params, "to": "2026-01-07T08:00:00Z"}))
    assert "cursor" in fields(client.get(path, params={**params, "cursor": "broken"}))
    assert "limit" in fields(client.get(path, params={**params, "limit": 2001}))
    assert client.get("/api/interfaces/90000000/rates", params=params).status_code == 404


async def test_run_list_kind_filters_page_and_total(client, devices: Devices) -> None:
    store = Store(devices.engine)
    rediscovery = await store.create_run("rediscovery", {})
    await store.start_run(rediscovery)
    await store.finish_run(rediscovery)
    for _ in range(20):
        run = await store.create_run("polling", {})
        await store.start_run(run)
        await store.finish_run(run)
    ordinary = client.get("/api/runs").json()
    assert ordinary["total"] == 2
    assert [row["kind"] for row in ordinary["items"]] == ["rediscovery", "discovery"]
    result = client.get("/api/runs", params={"kind": "polling", "limit": 3, "offset": 2}).json()
    assert result["total"] == 20 and len(result["items"]) == 3
    assert {row["kind"] for row in result["items"]} == {"polling"}
    assert client.get("/api/runs?kind=rediscovery").json()["total"] == 1
    assert "kind" in fields(client.get("/api/runs?kind=unexpected"))

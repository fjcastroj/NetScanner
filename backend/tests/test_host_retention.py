# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Retention of end-host data and snapshots version 2 (add-host-location D9, D13).

Entries are aged by moving their stored times back, as if they had been seen
earlier; nothing else is written. Addresses come from the lab run or from the
scripted agents, never from this file.
"""

from __future__ import annotations

import asyncio
import copy
import logging
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.collector.host_retention import RETENTION_EVERY, HostRetentionLoop
from netscanner.hosts import Host, hosts, port_roles
from netscanner.hosts.snapshot import snapshot_locations
from netscanner.store import evaluation
from netscanner.store.host_data import END_HOST_IP_MAC_TYPES
from netscanner.store.models import evaluation_snapshots
from netscanner.store.service import Store, utcnow

from .discovery_run import Network, discover
from .test_discovery_lab import SILENT, SRX, SW1, SW2, Lab, lab  # noqa: F401
from .test_discovery_runs import device
from .test_fdb_discovery import A, qbridge_fdb, run_on, secret_key, silent, switch  # noqa: F401

RETENTION = timedelta(days=30)
# Tables the retention never changes (D9).
KEPT_TABLES = (
    "devices", "interfaces", "device_addresses", "neighbor_entries", "aggregate_members",
    "collection_runs", "run_devices", "snmp_queries", "fdb_attempts", "identity_resolutions",
)  # fmt: skip


async def rows(engine: AsyncEngine, sql: str, **params: object) -> list[dict]:
    async with engine.begin() as conn:
        result = await conn.execute(text(sql), params)
        return [dict(r) for r in result.mappings()] if result.returns_rows else []


async def execute(engine: AsyncEngine, sql: str, **params: object) -> None:
    async with engine.begin() as conn:
        await conn.execute(text(sql), params)


async def age_entries(
    engine: AsyncEngine, days: int, where: str = "TRUE", ip_where: str | None = None, **params: Any
) -> None:
    """Move the stored times of forwarding and IP-MAC entries back by ``days``."""
    shift = f"interval '{int(days)} days'"
    await execute(
        engine,
        f"UPDATE fdb_entries SET entry_first_seen_at = entry_first_seen_at - {shift},"  # noqa: S608
        f" entry_last_seen_at = entry_last_seen_at - {shift} WHERE {where}",
        **params,
    )
    await execute(
        engine,
        f"UPDATE ip_mac_entries SET first_seen_at = first_seen_at - {shift},"  # noqa: S608
        f" last_seen_at = last_seen_at - {shift} WHERE {ip_where or where}",
        **params,
    )


async def age_run(engine: AsyncEngine, run_id: int, days: int) -> None:
    shift = f"interval '{int(days)} days'"
    await execute(
        engine,
        f"UPDATE collection_runs SET requested_at = requested_at - {shift},"  # noqa: S608
        f" started_at = started_at - {shift}, finished_at = finished_at - {shift} WHERE id = :r",
        r=run_id,
    )


async def managed_macs(engine: AsyncEngine) -> set[str]:
    found = await rows(
        engine,
        "SELECT phys_address::text AS mac FROM interfaces WHERE phys_address IS NOT NULL"
        " UNION SELECT lower(chassis_id) FROM devices WHERE chassis_id_subtype = 4",
    )
    return {r["mac"] for r in found}


async def table_text(engine: AsyncEngine, table: str) -> list[str]:
    # Table names come from KEPT_TABLES, not from input.
    found = await rows(engine, f"SELECT t::text AS row FROM {table} t ORDER BY t.id")  # noqa: S608
    return [r["row"] for r in found]


async def content(engine: AsyncEngine, run_id: int) -> dict:
    [found] = await rows(
        engine, "SELECT content FROM evaluation_snapshots WHERE run_id = :r", r=run_id
    )
    return found["content"]


# --- Stored entries (D9) ---------------------------------------------------------------


@pytest.mark.db
@pytest.mark.lab
async def test_retention_deletes_exactly_old_end_host_data(lab: Lab) -> None:  # noqa: F811
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert run.status == "completed"
    engine = lab.engine
    managed = await managed_macs(engine)
    [kept] = await rows(
        engine,
        "SELECT mac_address::text AS mac FROM fdb_entries"
        " WHERE NOT (mac_address::text = ANY(:managed)) ORDER BY mac_address LIMIT 1",
        managed=sorted(managed),
    )
    # The lab agents report no local IP-MAC entry: turn one end-host entry into one.
    await execute(
        engine,
        "UPDATE ip_mac_entries SET entry_type = 'local' WHERE id = (SELECT min(id)"
        " FROM ip_mac_entries WHERE NOT (mac_address::text = ANY(:managed))"
        " AND mac_address::text <> :kept)",
        managed=sorted(managed),
        kept=kept["mac"],
    )
    await age_entries(engine, 40)
    # One host seen 10 days ago: stale (7 days) but inside the retention.
    await age_entries(engine, -30, "mac_address::text = :m", m=kept["mac"])
    before = {t: await table_text(engine, t) for t in KEPT_TABLES}
    fdb_before = await rows(engine, "SELECT mac_address::text AS mac FROM fdb_entries")
    ip_before = await rows(
        engine, "SELECT mac_address::text AS mac, entry_type FROM ip_mac_entries"
    )

    counts = await Store(engine, stale_after=timedelta(days=7)).apply_host_retention(RETENTION)

    fdb_after = await rows(engine, "SELECT mac_address::text AS mac FROM fdb_entries")
    ip_after = await rows(engine, "SELECT mac_address::text AS mac, entry_type FROM ip_mac_entries")

    def end_host(r: dict) -> bool:
        return r["mac"] not in managed and r.get("entry_type", "dynamic") in END_HOST_IP_MAC_TYPES

    deleted_fdb = [r for r in fdb_before if end_host(r) and r["mac"] != kept["mac"]]
    deleted_ip = [r for r in ip_before if end_host(r) and r["mac"] != kept["mac"]]
    assert counts == {
        "fdb_entries": len(deleted_fdb),
        "ip_mac_entries": len(deleted_ip),
        "snapshots": 0,
    }
    assert deleted_fdb and deleted_ip
    assert sorted(r["mac"] for r in fdb_after) == sorted(
        r["mac"] for r in fdb_before if not end_host(r) or r["mac"] == kept["mac"]
    )
    assert sorted(map(str, ip_after)) == sorted(
        str(r) for r in ip_before if not end_host(r) or r["mac"] == kept["mac"]
    )
    # Kept however old: local entries and entries of managed MAC addresses.
    assert any(r["entry_type"] == "local" for r in ip_after)
    assert any(r["mac"] in managed for r in fdb_after)
    assert any(r["mac"] == kept["mac"] for r in fdb_after)
    # Nothing else changed, row by row.
    for table, text_rows in before.items():
        assert await table_text(engine, table) == text_rows, table


@pytest.mark.db
async def test_each_port_of_a_moved_host_is_kept_until_its_own_limit(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
) -> None:
    await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(1, port=1)))
    await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(1, port=2)))
    await age_entries(engine, 40, "bridge_port = 1", "FALSE")
    await age_entries(engine, 20, "bridge_port = 2", "FALSE")
    store = Store(engine)
    assert (await store.apply_host_retention(RETENTION))["fdb_entries"] == 1
    remaining = await rows(engine, "SELECT bridge_port FROM fdb_entries")
    assert remaining == [{"bridge_port": 2}]
    await age_entries(engine, 20, "bridge_port = 2", "FALSE")  # now 40 days old as well
    assert (await store.apply_host_retention(RETENTION))["fdb_entries"] == 1
    assert await rows(engine, "SELECT id FROM fdb_entries") == []


@pytest.mark.db
@pytest.mark.lab
async def test_entries_are_aged_by_their_last_sighting_not_their_first(lab: Lab) -> None:  # noqa: F811
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    engine = lab.engine
    # Seen first 40 days ago, last seen now: inside the retention.
    await execute(
        engine,
        "UPDATE fdb_entries SET entry_first_seen_at = entry_first_seen_at - interval '40 days'",
    )
    await execute(
        engine, "UPDATE ip_mac_entries SET first_seen_at = first_seen_at - interval '40 days'"
    )
    before = {t: await table_text(engine, t) for t in ("fdb_entries", "ip_mac_entries")}
    assert before["fdb_entries"] and before["ip_mac_entries"]
    counts = await Store(engine).apply_host_retention(RETENTION)
    assert counts == {"fdb_entries": 0, "ip_mac_entries": 0, "snapshots": 0}
    for table, text_rows in before.items():
        assert await table_text(engine, table) == text_rows, table


@pytest.mark.db
async def test_deleting_entries_cited_as_evidence_leaves_no_broken_reference(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
) -> None:
    run = await run_on(
        engine, secret_key, silent, switch(fdb=qbridge_fdb(2, port=1)), snapshot=True
    )
    store = Store(engine)
    located = await hosts(store)
    assert len(located) == 2 and all(h.location.evidence for h in located)
    [gone, kept] = sorted(h.mac for h in located)
    [device_id] = {r["device_id"] for r in await rows(engine, "SELECT device_id FROM fdb_entries")}
    await age_entries(engine, 40, "mac_address::text = :m", m=gone)

    # No foreign key points at an entry: the delete goes through.
    assert (await store.apply_host_retention(RETENTION))["fdb_entries"] == 1
    # Locations, roles and their evidence are computed when reading: the host
    # deleted is no longer known, the other one keeps its location.
    after = await hosts(store)
    assert [h.mac for h in after] == [kept]
    assert after[0].location.kind == located[1 if located[1].mac == kept else 0].location.kind
    assert await hosts(store, macs=[gone]) == []
    assert set(await port_roles(store, device_id))
    # The run's snapshot is a copy: it still reads back (until its own purge, D9).
    assert (await store.get_snapshot(run.run_id))["host_data"] == "present"
    # A later run builds its snapshot from what is left.
    later = await run_on(
        engine, secret_key, silent, switch(fdb=qbridge_fdb(2, port=1)), snapshot=True
    )
    assert len((await store.get_snapshot(later.run_id))["host_locations"]) == 2


# --- Snapshots (D9, D13) --------------------------------------------------------------------


@pytest.mark.db
@pytest.mark.lab
async def test_snapshot_version_2_after_the_lab_run_and_its_purge(lab: Lab) -> None:  # noqa: F811
    first = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1, snapshot=True)
    second = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1, snapshot=True)
    store = Store(lab.engine)
    snapshot = await store.get_snapshot(first.run_id)
    assert snapshot["schema_version"] == 2
    assert (snapshot["host_data"], snapshot["host_data_removed_at"]) == ("present", None)
    by_name = {
        d["groups"]["system"]["values"]["sys_name"]: d
        for d in snapshot["devices"]
        if d["groups"].get("system")
    }
    sw1 = by_name["lab-sw-01"]
    assert sw1["fdb_attempt"]["status"] == "complete" and sw1["fdb"]
    assert all(e["present"] for e in sw1["fdb"])
    assert {a["status"] for a in snapshot["fdb_attempts"]} >= {"complete", "not_bridge"}
    reasons = {loc["reason"] for loc in snapshot["host_locations"]}
    assert {"single_access_port", "multiple_access_ports", "only_infrastructure_ports"} <= reasons
    assert all(s["confirmed"] for loc in snapshot["host_locations"] for s in loc["sightings"])

    original = await content(lab.engine, first.run_id)
    untouched = await content(lab.engine, second.run_id)
    await age_run(lab.engine, first.run_id, 31)
    counts = await store.apply_host_retention(RETENTION)
    assert counts["snapshots"] == 1
    purged = await content(lab.engine, first.run_id)
    assert await content(lab.engine, second.run_id) == untouched  # inside the limit
    assert "host_locations" not in purged and purged["host_data_removed_at"]
    assert purged["schema_version"] == 2
    for key in original:
        if key not in ("devices", "host_locations"):
            assert purged[key] == original[key], key
    managed = await managed_macs(lab.engine)
    for before, after in zip(original["devices"], purged["devices"], strict=True):
        assert "fdb" not in after
        for key in before:
            if key not in ("fdb", "ip_mac"):
                assert after[key] == before[key], key
        assert after["ip_mac"] == [
            r for r in before["ip_mac"]
            if r["groups"]["entry"]["values"]["entry_type"] == "local"
            or r["groups"]["entry"]["values"]["mac_address"] in managed
        ]  # fmt: skip
    read = await store.get_snapshot(first.run_id)
    assert (read["host_data"], read["host_data_removed_at"]) == (
        "removed",
        purged["host_data_removed_at"],
    )


@pytest.mark.db
@pytest.mark.lab
async def test_version_1_snapshot_read_and_purged(lab: Lab) -> None:  # noqa: F811
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1, snapshot=True)
    v1 = copy.deepcopy(await content(lab.engine, run.run_id))
    for key in ("host_locations", "fdb_attempts"):
        v1.pop(key)
    for d in v1["devices"]:
        d.pop("fdb")
        d.pop("fdb_attempt")
    v1["schema_version"] = 1
    async with lab.engine.begin() as conn:
        await conn.execute(
            evaluation_snapshots.update()
            .where(evaluation_snapshots.c.run_id == run.run_id)
            .values(content=v1, schema_version=1)
        )
    store = Store(lab.engine)
    assert (await store.get_snapshot(run.run_id))["host_data"] == "present"
    await age_run(lab.engine, run.run_id, 31)
    assert (await store.apply_host_retention(RETENTION))["snapshots"] == 1
    purged = await content(lab.engine, run.run_id)
    managed = await managed_macs(lab.engine)
    assert purged["schema_version"] == 1 and purged["host_data_removed_at"]
    assert {k for k in purged} == {*v1, "host_data_removed_at"}
    for before, after in zip(v1["devices"], purged["devices"], strict=True):
        assert {k: v for k, v in after.items() if k != "ip_mac"} == {
            k: v for k, v in before.items() if k != "ip_mac"
        }
        assert all(
            r["groups"]["entry"]["values"]["entry_type"] not in END_HOST_IP_MAC_TYPES
            or r["groups"]["entry"]["values"]["mac_address"] in managed
            for r in after["ip_mac"]
        )
    assert (await store.get_snapshot(run.run_id))["host_data"] == "removed"


@pytest.mark.db
async def test_snapshot_without_end_host_data_is_unchanged(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
) -> None:
    run = await run_on(engine, secret_key, silent, device("rt-a"), snapshot=True)
    store = Store(engine)
    assert (await store.get_snapshot(run.run_id))["host_data"] == "none_collected"
    original = await content(engine, run.run_id)
    await age_run(engine, run.run_id, 31)
    assert (await store.apply_host_retention(RETENTION))["snapshots"] == 0
    after = await content(engine, run.run_id)
    assert after == original and "host_data_removed_at" not in after


@pytest.mark.db
async def test_snapshots_of_a_host_moved_by_a_later_run(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
) -> None:
    first = await run_on(
        engine, secret_key, silent, switch(fdb=qbridge_fdb(1, port=1)), snapshot=True
    )
    before = await content(engine, first.run_id)
    second = await run_on(
        engine, secret_key, silent, switch(fdb=qbridge_fdb(1, port=2)), snapshot=True
    )
    later = await Store(engine).get_snapshot(second.run_id)

    def ports(doc: dict) -> list[str]:
        return [c["port_name"] for loc in doc["host_locations"] for c in loc["candidates"]]

    assert ports(before) == ["port1"] and ports(later) == ["port2"]
    [device_doc] = later["devices"]
    # Only the entry the run observed: the earlier port is history, left out (D13).
    present = sorted((e["key"]["bridge_port"], e["present"]) for e in device_doc["fdb"])
    assert present == [(2, True)]
    assert await content(engine, first.run_id) == before  # the earlier snapshot is kept as it was


# --- Collector loop -----------------------------------------------------------------------


class FakeStore:
    def __init__(self, fail: int = 0) -> None:
        self.calls: list[timedelta] = []
        self.fail = fail

    async def apply_host_retention(self, retention: timedelta, batch: int = 1000) -> dict:
        self.calls.append(retention)
        if self.fail:
            self.fail -= 1
            raise OSError("connection refused to 10.99.0.250")
        return {"fdb_entries": 2, "ip_mac_entries": 0, "snapshots": 0}


def loop_with(store: FakeStore) -> tuple[HostRetentionLoop, list[float]]:
    now = [0.0]
    slept: list[float] = []

    async def sleep(stop: asyncio.Event, seconds: float) -> None:
        slept.append(seconds)
        now[0] += seconds
        await asyncio.sleep(0)  # yield, as the real wait does

    settings = SimpleNamespace(host_retention=RETENTION, collector_check_interval=5)
    loop = HostRetentionLoop(settings, store, clock=lambda: now[0], sleep=sleep)  # type: ignore[arg-type]
    return loop, slept


async def test_retention_runs_at_start_and_once_an_hour(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO)
    store = FakeStore()
    loop, slept = loop_with(store)
    stop = asyncio.Event()
    for _ in range(3):
        await loop.step(stop)
    assert store.calls == [RETENTION] * 3
    assert slept == [RETENTION_EVERY] * 3
    assert "host retention: {'fdb_entries': 2" in caplog.text


async def test_database_failure_is_logged_by_category_and_retried(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    store = FakeStore(fail=1)
    loop, slept = loop_with(store)
    stop, ready = asyncio.Event(), asyncio.Event()
    ready.set()

    async def stop_after_two() -> None:
        while len(store.calls) < 2:  # noqa: ASYNC110 - the fake loop advances at once
            await asyncio.sleep(0)
        stop.set()

    await asyncio.gather(loop.run(stop, ready), stop_after_two())
    assert slept[0] == 5  # the check interval after the failure
    assert (
        "10.99.0.250" not in caplog.text and "host retention: database unavailable" in caplog.text
    )


# --- Runs without an end time (D9) ---------------------------------------------------


@pytest.mark.db
@pytest.mark.parametrize("status", ["completed", "failed"])
async def test_a_closed_run_cannot_lose_its_end_time(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    status: str,
) -> None:
    run = await run_on(engine, secret_key, silent, device("rt-a"))
    with pytest.raises(IntegrityError):
        await execute(
            engine,
            "UPDATE collection_runs SET status = :s, finished_at = NULL WHERE id = :r",
            s=status,
            r=run.run_id,
        )


@pytest.mark.db
@pytest.mark.parametrize(
    ("status", "started_days", "created_days", "purged"),
    [
        # Left running (hung, or failed before it was closed): dated by its start.
        ("running", 31, 31, True),
        ("running", 31, 1, True),
        # Really in progress: started within the limit, never touched.
        ("running", 1, 1, False),
        # Neither time: dated by the snapshot's own creation.
        ("pending", None, 31, True),
        ("pending", None, 1, False),
    ],
)
async def test_snapshot_of_a_run_without_an_end_time(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    status: str,
    started_days: int | None,
    created_days: int,
    purged: bool,
) -> None:
    run = await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(1)), snapshot=True)
    original = await content(engine, run.run_id)
    # Only a direct write can leave a snapshot beside an open run: the store
    # writes one in the same transaction that closes its run.
    started = "NULL" if started_days is None else f"now() - interval '{int(started_days)} days'"
    await execute(
        engine,
        f"UPDATE collection_runs SET status = :s, finished_at = NULL, started_at = {started},"  # noqa: S608
        f" requested_at = coalesce({started}, now()) WHERE id = :r",
        s=status,
        r=run.run_id,
    )
    await execute(
        engine,
        f"UPDATE evaluation_snapshots SET created_at = now() - interval '{int(created_days)} days'"  # noqa: S608
        " WHERE run_id = :r",
        r=run.run_id,
    )
    counts = await Store(engine).apply_host_retention(RETENTION)
    after = await content(engine, run.run_id)
    assert counts["snapshots"] == int(purged)
    if purged:
        assert after["host_data_removed_at"] and "host_locations" not in after
    else:
        assert after == original
    [stored] = await rows(engine, "SELECT status FROM collection_runs WHERE id = :r", r=run.run_id)
    assert stored["status"] == status  # the run itself is never changed


# --- What a snapshot holds: only what its run observed (D9, D13) ----------------------------


async def started_at(engine: AsyncEngine, run_id: int) -> datetime:
    [found] = await rows(engine, "SELECT started_at FROM collection_runs WHERE id = :r", r=run_id)
    return found["started_at"]


def assert_only_this_run(doc: dict, since: datetime) -> None:
    """Every end-host datum of the snapshot was observed by its run (R + 1 hour at most)."""
    for d in doc["devices"]:
        for e in d["fdb"]:
            assert e["present"] and e["groups"]["entry"]["last_run_id"] == doc["run_id"]
        for r in d["ip_mac"]:
            assert r["groups"]["entry"]["last_run_id"] == doc["run_id"]
    for loc in doc["host_locations"]:
        listed = {s["entry_id"] for s in loc["sightings"]}
        assert listed
        assert all(datetime.fromisoformat(s["last_seen_at"]) >= since for s in loc["sightings"])
        for c in loc["candidates"] + loc["unconfirmed_candidates"]:
            assert set(c["entry_ids"]) <= listed
        if loc["evidence"]:
            assert {i["id"] for i in loc["evidence"]["inputs"]} <= listed


def live(found: list[Host]) -> dict[str, tuple]:
    return {
        h.mac: (h.location.kind, h.location.reason, list(h.location.flags),
                list(h.location.unconfirmed_devices))
        for h in found
    }  # fmt: skip


def in_snapshot(doc: dict) -> dict[str, tuple]:
    return {
        loc["mac"]: (loc["kind"], loc["reason"], loc["flags"], loc["unconfirmed_devices"])
        for loc in doc["host_locations"]
    }


@pytest.mark.db
@pytest.mark.lab
async def test_snapshot_of_a_run_that_does_not_attempt_lab_sw_02(lab: Lab) -> None:  # noqa: F811
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    second = await lab.discover(
        seeds=[SRX, SW1, SILENT], max_depth=1, exclusions=[f"{SW2}/32"], snapshot=True
    )
    store = Store(lab.engine)
    found = await hosts(store)
    doc = await store.get_snapshot(second.run_id)
    since = await started_at(lab.engine, second.run_id)
    assert_only_this_run(doc, since)
    # lab-sw-02 was not reached: none of its entries is in the snapshot.
    sw2 = (await second.by_address()).get(SW2, {}).get("device_id")
    assert all(d["id"] != sw2 for d in doc["devices"])
    snapshot = in_snapshot(doc)
    observed = {h.mac for h in found if any(s.last_seen_at >= since for s in h.sightings)}
    assert set(snapshot) == observed
    assert {m: c for m, c in live(found).items() if m in observed} == snapshot
    mixed = [loc for loc in doc["host_locations"] if "mixed_runs" in loc["flags"]]
    assert len(mixed) == 5
    for loc in mixed:
        # Direct on lab-sw-02's access port, confirmed by the first run: the
        # classification stays, but that sighting and its port are not listed.
        assert (loc["kind"], loc["reason"]) == ("direct", "single_access_port")
        assert loc["candidates"] == []
        assert loc["omitted_sightings"] == {"previous_run": 1, "retention_expired": 0}
        assert loc["evidence"]["omitted_by_reason"]["previous_run"] == 1


@pytest.mark.db
@pytest.mark.lab
async def test_snapshot_of_a_run_where_lab_sw_02_does_not_answer(lab: Lab) -> None:  # noqa: F811
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    network = Network({a: p for a, p in lab.network.ports.items() if a != SW2},
                      default=lab.silent.port)  # fmt: skip
    second = await discover(
        lab.engine,
        lab.secret_key,
        network,
        credential={"version": "2c", "community": "netscanner-lab"},
        seeds=[SRX, SW1, SW2, SILENT],
        max_depth=1,
        snapshot=True,
    )
    store = Store(lab.engine)
    found = await hosts(store)
    doc = await store.get_snapshot(second.run_id)
    since = await started_at(lab.engine, second.run_id)
    assert_only_this_run(doc, since)
    snapshot = in_snapshot(doc)
    assert snapshot and {m: c for m, c in live(found).items() if m in snapshot} == snapshot
    behind = [h for h in found if h.location.unconfirmed_candidates]
    assert len(behind) == 5
    for h in behind:
        loc = next(x for x in doc["host_locations"] if x["mac"] == h.mac)
        # The unconfirmed alternative on lab-sw-02 belongs to the first run.
        assert loc["unconfirmed_candidates"] == []
        assert "unconfirmed_devices" in loc["flags"]
        assert loc["omitted_sightings"]["previous_run"] >= 1


@pytest.mark.db
async def test_host_not_observed_by_the_run_is_not_in_its_snapshot(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
) -> None:
    await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(2, port=1)))
    # The switch is not attempted: its entries stay present, from the first run.
    second = await run_on(
        engine, secret_key, silent, switch(), exclusions=[f"{A}/32"], snapshot=True
    )
    store = Store(engine)
    assert len([h for h in await hosts(store) if h.location.kind != "not_located"]) == 2
    doc = await store.get_snapshot(second.run_id)
    assert doc["host_locations"] == [] and doc["devices"] == []
    assert doc["host_data"] == "none_collected"


@pytest.mark.db
async def test_discovery_run_applies_the_retention_before_reading(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    caplog: pytest.LogCaptureFixture,
) -> None:
    """With the collector stopped, the next discovery run removes expired data first."""
    await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(2, port=1)))
    before = await rows(engine, "SELECT mac_address::text AS mac FROM fdb_entries ORDER BY 1")
    await age_entries(engine, 40)  # no retention ran since
    caplog.set_level(logging.INFO)
    run = await run_on(
        engine, secret_key, silent, switch(fdb=qbridge_fdb(1, port=1)), snapshot=True
    )
    assert "host retention: {'fdb_entries': 2, 'ip_mac_entries': 0, 'snapshots': 0}" in caplog.text
    assert not any(r["mac"] in caplog.text for r in before)
    after = await rows(
        engine, "SELECT mac_address::text AS mac, entry_first_seen_at AS first FROM fdb_entries"
    )
    # The host seen again is learned anew; the other one is gone.
    assert [r["mac"] for r in after] == [before[0]["mac"]]
    assert after[0]["first"] >= await started_at(engine, run.run_id)
    doc = await Store(engine).get_snapshot(run.run_id)
    assert [loc["mac"] for loc in doc["host_locations"]] == [before[0]["mac"]]
    assert_only_this_run(doc, await started_at(engine, run.run_id))


@pytest.mark.db
async def test_snapshot_leaves_out_what_is_past_the_retention(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
) -> None:
    """The filter at creation, apart from the retention job: built later than the
    retention, a snapshot holds none of the run's end-host data."""
    run = await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(2, port=1)))
    async with engine.connect() as conn:
        now = utcnow()
        on_time = await evaluation.build_snapshot(
            conn, run.run_id, now, snapshot_locations, RETENTION
        )
        late = await evaluation.build_snapshot(
            conn, run.run_id, now + RETENTION + timedelta(days=1), snapshot_locations, RETENTION
        )
    assert len(on_time["devices"][0]["fdb"]) == 2 and len(on_time["host_locations"]) == 2
    assert late["devices"][0]["fdb"] == [] and late["host_locations"] == []


@pytest.mark.db
@pytest.mark.parametrize(
    ("age", "purged"),
    [(RETENTION - timedelta(hours=1), False), (RETENTION + timedelta(minutes=1), True)],
)
async def test_snapshot_is_purged_once_its_run_started_past_the_retention(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    age: timedelta,
    purged: bool,
) -> None:
    """Nothing in the snapshot precedes its run's start, so dating it by the start
    keeps every datum at most the retention plus one job period (D9)."""
    run = await run_on(
        engine, secret_key, silent, switch(fdb=qbridge_fdb(2, port=1)), snapshot=True
    )
    assert_only_this_run(await content(engine, run.run_id), await started_at(engine, run.run_id))
    seconds = int(age.total_seconds())
    await execute(
        engine,
        f"UPDATE collection_runs SET requested_at = requested_at - interval '{seconds} seconds',"  # noqa: S608
        f" started_at = started_at - interval '{seconds} seconds' WHERE id = :r",
        r=run.run_id,
    )
    counts = await Store(engine).apply_host_retention(RETENTION)
    assert counts["snapshots"] == int(purged)

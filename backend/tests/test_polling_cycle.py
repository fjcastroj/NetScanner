# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Polling cycles against scripted agents and the lab (add-interface-polling 3.2 to 3.4).

Two scripted devices behind lab addresses: ``sw-a`` (10.99.0.21) with 64-bit
counters on four interfaces and ``sw-b`` (10.99.0.22) with 32-bit counters
only. Their inventory comes from a real discovery run. Every test prints the
datagrams its cycle sent, as the cycle summary counts them.
"""

from __future__ import annotations

import json
import logging
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass

import pytest
from pysnmp.proto import rfc1902, rfc1905
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.core.logging_setup import configure_logging
from netscanner.scope import ScopePolicy
from netscanner.snmp.walker import SnmpLimits
from netscanner.store import polling as store_polling

from .conftest import Canaries, DiscoveryLab, all_rows_text
from .discovery_run import Network, discover, save_credential
from .polling_run import (
    FAST,
    counter_device,
    create,
    cycle,
    deselect,
    if_oid,
    ifx_oid,
    interfaces_of,
    read,
    rows,
    run,
    select,
    set_scope,
)
from .snmp_agent import Behaviour, ScriptedAgent

pytestmark = pytest.mark.db

A, B, SILENT = "10.99.0.21", "10.99.0.22", "10.99.0.9"
LAB = "10.99.0.0/24"
COMMUNITY = "scripted-" + secrets.token_hex(4)
HC_IN = 10**12  # sw-a's ifHCInOctets.i is HC_IN + i


@dataclass
class Devices:
    a: ScriptedAgent
    b: ScriptedAgent
    network: Network
    a_if: dict[int, int]  # if_index -> interface id
    b_if: dict[int, int]
    secret_key: str
    engine: AsyncEngine

    async def cycle(self, **kwargs):
        return await cycle(self.engine, self.secret_key, self.network, **kwargs)


@pytest.fixture
def secret_key(store_settings: Settings) -> str:
    return store_settings.secret_key.get_secret_value()


@pytest.fixture
async def devices(engine: AsyncEngine, secret_key: str) -> AsyncIterator[Devices]:
    a = ScriptedAgent(counter_device("sw-a", 4), community=COMMUNITY)
    b = ScriptedAgent(counter_device("sw-b", 2, hc=False, speed=10**8), community=COMMUNITY)
    silent = ScriptedAgent({}, community=COMMUNITY, behaviour=Behaviour(stop_after=0))
    async with a, b, silent:
        network = Network({A: a.port, B: b.port}, default=silent.port)
        found = await discover(
            engine, secret_key, network, credential={"version": "2c", "community": COMMUNITY},
            seeds=[A, B], snmp_limits=FAST,
        )  # fmt: skip
        assert found.status == "completed"
        await set_scope(engine, [LAB])
        yield Devices(
            a, b, network, await interfaces_of(engine, A), await interfaces_of(engine, B),
            secret_key, engine,
        )  # fmt: skip


def report(name: str, done) -> None:
    s = done.summary
    print(
        f"\n[datagrams] {name}: reported {s['reported_datagrams']}, "
        f"budget consumed {s['budget_consumed']}, queries {len(done.queries)}"
    )


async def width_of(engine: AsyncEngine, selection_id: int) -> int | None:
    [row] = await rows(
        engine, "SELECT counter_width FROM monitored_interfaces WHERE id = :s", s=selection_id
    )
    return row["counter_width"]


def no_unavailable(done) -> bool:
    return all(s["status"] != "not_available" for s in done.samples)


# --- Objects read ----------------------------------------------------------------------------


async def test_interface_with_64_bit_counters(devices: Devices) -> None:
    selection = await select(devices.engine, devices.a_if[3])
    before = len(devices.a.get_sizes)
    done = await devices.cycle()
    assert done.status == "completed"
    assert [(q["mib_object"], q["outcome"], q["row_count"]) for q in done.queries] == [
        ("NETSCANNER::ifCounters64", "ok", 1)
    ]
    assert devices.a.get_sizes[before:] == [9]  # sysUpTime.0 and eight objects
    [sample] = done.samples
    assert (sample["counter_width"], sample["status"]) == (64, "ok")
    assert int(sample["in_octets"]) == HC_IN + 3  # ifHCInOctets.3 was asked
    assert int(sample["out_octets"]) == 2 * 10**12 + 3
    assert sample["sys_uptime"] == 8_640_000 and sample["speed_bps"] == 10**9
    assert sample["if_type"] == 6 and sample["speed_query_id"] is not None
    assert await width_of(devices.engine, selection) == 64
    assert done.summary["interfaces_sampled"] == 1
    report("64-bit interface", done)


async def test_device_with_32_bit_counters_only(devices: Devices) -> None:
    selection = await select(devices.engine, devices.b_if[1])
    first = await devices.cycle()
    # Same cycle: 64-bit first, both octet counters noSuchObject, then 32-bit.
    assert [(q["mib_object"], q["row_count"]) for q in first.queries] == [
        ("NETSCANNER::ifCounters64", 0),
        ("NETSCANNER::ifCounters32", 1),
    ]
    [sample] = first.samples
    assert (sample["counter_width"], int(sample["in_octets"])) == (32, 1000)
    assert sample["status"] == "partial"  # no ifXTable: no discontinuity time
    assert await width_of(devices.engine, selection) == 32
    second = await devices.cycle()
    assert [q["mib_object"] for q in second.queries] == ["NETSCANNER::ifCounters32"]
    report("32-bit fallback, first cycle", first)
    report("32-bit, later cycle", second)


async def test_width_tried_again_after_selecting_again(devices: Devices) -> None:
    old = await select(devices.engine, devices.b_if[1])
    await devices.cycle()
    assert await width_of(devices.engine, old) == 32
    await deselect(devices.engine, old)
    new = await select(devices.engine, devices.b_if[1])
    done = await devices.cycle()
    assert [q["mib_object"] for q in done.queries] == [
        "NETSCANNER::ifCounters64",
        "NETSCANNER::ifCounters32",
    ]
    assert [s["selection_id"] for s in done.samples] == [new]
    kept = await rows(
        devices.engine, "SELECT count(*) AS n FROM interface_samples WHERE selection_id = :s", s=old
    )
    assert kept[0]["n"] == 1  # earlier samples stay under the earlier selection


async def test_width_update_is_conditional_on_the_frozen_selection(devices: Devices) -> None:
    # The cycle is created (selection frozen) and, before it runs, the interface is
    # deselected and selected again: a race with the administrator.
    old = await select(devices.engine, devices.b_if[1])
    run_id = await create(devices.engine)
    await deselect(devices.engine, old)
    new = await select(devices.engine, devices.b_if[1])
    done = await run(devices.engine, devices.secret_key, devices.network, run_id)
    assert [s["selection_id"] for s in done.samples] == [old]  # stored under the frozen id
    assert await width_of(devices.engine, old) is None  # ended: no width written
    assert await width_of(devices.engine, new) is None  # created meanwhile: never touched
    # The rule itself: once, only on an active selection.
    async with devices.engine.begin() as conn:
        assert not await store_polling.set_counter_width(conn, old, 32)
        assert await store_polling.set_counter_width(conn, new, 32)
        assert not await store_polling.set_counter_width(conn, new, 64)
    assert await width_of(devices.engine, new) == 32


async def test_interface_that_no_longer_exists(devices: Devices) -> None:
    gone = {
        oid_: [rfc1905.noSuchInstance]
        for oid_ in (
            ifx_oid(6, 2), ifx_oid(10, 2), ifx_oid(19, 2), if_oid(10, 2), if_oid(16, 2),
            if_oid(13, 2), if_oid(14, 2), if_oid(19, 2), if_oid(20, 2), if_oid(8, 2),
        )
    }  # fmt: skip
    devices.a.behaviour.sequences.update(gone)
    s1 = await select(devices.engine, devices.a_if[1])
    s2 = await select(devices.engine, devices.a_if[2])
    done = await devices.cycle()
    assert done.status == "completed"
    by_selection = {s["selection_id"]: s for s in done.samples}
    assert by_selection[s1]["status"] == "ok"
    assert by_selection[s2]["status"] == "not_available"
    assert by_selection[s2]["in_octets"] is None
    assert await width_of(devices.engine, s2) is None  # no width from an absent interface
    report("interface that no longer exists", done)


async def test_object_not_implemented_gives_partial(devices: Devices) -> None:
    devices.a.behaviour.sequences[ifx_oid(19, 1)] = [rfc1905.noSuchObject]
    await select(devices.engine, devices.a_if[1])
    done = await devices.cycle()
    [sample] = done.samples
    assert sample["status"] == "partial" and sample["discontinuity_time"] is None
    assert int(sample["in_octets"]) == HC_IN + 1


async def test_device_does_not_answer(devices: Devices) -> None:
    devices.b.behaviour.stop_after = devices.b.responses  # silent from now on
    await select(devices.engine, devices.a_if[1])
    await select(devices.engine, devices.b_if[1])
    done = await devices.cycle()
    assert done.status == "completed"
    b_queries = [q for q in done.queries if q["outcome"] == "no_response"]
    assert len(b_queries) == 1 and b_queries[0]["row_count"] == 0
    assert b_queries[0]["error_category"] is None  # nothing said about the cause
    # Only sw-a's interface has a sample; sw-b's query left none.
    [sample] = done.samples
    assert sample["device_id"] != b_queries[0]["device_id"]
    assert done.summary["interfaces_not_sampled"] == {"no_response": 1}
    assert no_unavailable(done)
    report("device does not answer", done)


async def test_too_big_split_in_two(devices: Devices) -> None:
    devices.a.behaviour.too_big_above = 17  # two interfaces fit, four do not
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    before = len(devices.a.get_sizes)
    done = await devices.cycle()
    assert devices.a.get_sizes[before:] == [33, 17, 17]
    assert [(q["outcome"], q["error_category"], q["row_count"]) for q in done.queries] == [
        ("error", "error_status:tooBig", 0),
        ("ok", None, 2),
        ("ok", None, 2),
    ]
    assert len(done.samples) == 4
    assert done.summary["reported_datagrams"] == done.summary["budget_consumed"] == 3
    report("tooBig split 4 -> 2 + 2", done)


async def test_too_big_down_to_one_interface(devices: Devices) -> None:
    devices.a.behaviour.too_big_above = 8  # not even one interface fits
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    before = len(devices.a.get_sizes)
    done = await devices.cycle()
    assert devices.a.get_sizes[before:] == [33, 17, 9, 9, 17, 9, 9]
    assert len(done.queries) == 7
    assert {(q["outcome"], q["error_category"]) for q in done.queries} == {
        ("error", "error_status:tooBig")
    }
    assert done.samples == [] and done.summary["interfaces_not_sampled"] == {"error": 4}
    assert done.summary["budget_consumed"] == 7  # every tooBig request consumed budget
    report("tooBig down to one interface", done)


async def test_error_status(devices: Devices) -> None:
    devices.a.behaviour.error_status = "genErr"
    devices.a.behaviour.error_after = devices.a.responses
    await select(devices.engine, devices.a_if[1])
    done = await devices.cycle()
    [query] = done.queries
    assert (query["outcome"], query["error_category"]) == ("error", "error_status:genErr")
    assert done.samples == [] and done.status == "completed"
    report("error status", done)


async def test_out_of_range_value_rejects_that_sample_only(devices: Devices) -> None:
    devices.b.behaviour.sequences[if_oid(10, 1)] = [rfc1902.Counter64(2**32 + 5)]
    s1 = await select(devices.engine, devices.b_if[1])
    s2 = await select(devices.engine, devices.b_if[2])
    done = await devices.cycle()
    query = next(q for q in done.queries if q["mib_object"] == "NETSCANNER::ifCounters32")
    assert (query["row_count"], query["rejected_count"]) == (2, 1)
    assert [s["selection_id"] for s in done.samples] == [s2]
    assert s1 not in {s["selection_id"] for s in done.samples}
    assert str(2**32 + 5) not in await all_rows_text(devices.engine)
    assert done.summary["interfaces_not_sampled"] == {"rejected": 1}


# --- Scope and credential -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("allowed", "excluded", "reason"),
    [(["10.99.0.0/28"], [], "out_of_scope"), ([LAB], [f"{A}/32"], "excluded")],
)
async def test_device_outside_the_scope_gets_no_datagram(
    devices: Devices, allowed: list[str], excluded: list[str], reason: str
) -> None:
    await select(devices.engine, devices.a_if[1])
    await select(devices.engine, devices.a_if[2])
    await set_scope(devices.engine, allowed, excluded)
    before = devices.a.requests
    done = await devices.cycle()
    assert devices.a.requests == before  # not one datagram
    assert done.queries == [] and done.samples == []
    assert done.summary["interfaces_not_sampled"] == {reason: 2}
    assert done.record["parameters"]["allowed_ranges"] == allowed


async def test_device_without_management_address(devices: Devices) -> None:
    await select(devices.engine, devices.b_if[1])
    async with devices.engine.begin() as conn:
        await conn.execute(
            text("DELETE FROM device_addresses WHERE host(address) = :a AND source = 'management'"),
            {"a": B},
        )
    before = devices.b.requests
    done = await devices.cycle()
    assert devices.b.requests == before
    assert done.summary["interfaces_not_sampled"] == {"no_management_address": 1}


async def test_credential_not_usable_fails_before_any_datagram(devices: Devices) -> None:
    await select(devices.engine, devices.a_if[1])
    async with devices.engine.begin() as conn:
        await conn.execute(text("UPDATE snmp_credentials SET key_id = :k"), {"k": "0" * 32})
    before = devices.a.requests
    done = await devices.cycle()
    assert (done.status, done.record["error_category"]) == ("failed", "credential_unreadable")
    assert devices.a.requests == before and done.queries == []


async def test_parameters_are_frozen_and_hold_no_secret(devices: Devices) -> None:
    await select(devices.engine, devices.a_if[2])
    done = await devices.cycle()
    params = done.record["parameters"]
    assert params["allowed_ranges"] == [LAB] and params["credential_id"]
    assert params["limits"] == {"max_datagrams": 2000, "max_varbinds": 33}
    [device] = params["devices"]
    assert device["target_address"] == A
    [interface] = device["interfaces"]
    assert interface["if_index"] == 2 and interface["speed_bps"] == 10**9
    assert interface["if_type"] == 6 and interface["counter_width"] is None
    assert COMMUNITY not in json.dumps(params)


# --- Load: budget, splits and scope checks -----------------------------------------------------


async def test_budget_exhausted(devices: Devices) -> None:
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    await select(devices.engine, devices.b_if[1])
    done = await devices.cycle(max_datagrams=1)
    assert done.status == "completed"
    assert done.summary["budget_consumed"] == 1 and done.summary["limits_reached"] == [
        "max_datagrams"
    ]
    assert done.summary["interfaces_not_sampled"]["limit_reached"] >= 1
    assert no_unavailable(done)
    report("budget of 1 datagram", done)


async def test_budget_exhausted_during_a_split(devices: Devices) -> None:
    devices.a.behaviour.too_big_above = 17
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    done = await devices.cycle(max_datagrams=2)
    # 33 varbinds (tooBig) and the first half are sent; the second half is not covered.
    assert [(q["outcome"], q["row_count"]) for q in done.queries] == [("error", 0), ("ok", 2)]
    assert done.status == "completed"
    assert done.summary["interfaces_not_sampled"] == {"limit_reached": 2}
    assert done.summary["limits_reached"] == ["max_datagrams"]
    assert len(done.samples) == 2 and no_unavailable(done)
    report("budget exhausted during a split", done)


async def test_split_requests_pass_the_scope_check_and_the_budget(
    devices: Devices, monkeypatch: pytest.MonkeyPatch
) -> None:
    checks: list[str] = []
    real = ScopePolicy.contains

    def counting(self: ScopePolicy, address: object) -> bool:
        checks.append(str(address))
        return real(self, address)

    monkeypatch.setattr(ScopePolicy, "contains", counting)
    devices.a.behaviour.too_big_above = 17
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    before = devices.a.requests
    done = await devices.cycle()
    sent = devices.a.requests - before
    assert sent == 3  # the tooBig request and its two halves
    assert checks.count(A) >= sent  # the frozen scope was asked before every datagram
    assert done.summary["budget_consumed"] == sent  # each one reserved and used budget


# --- Summary ------------------------------------------------------------------------------------


async def test_summary_computed_from_the_cycle(devices: Devices) -> None:
    devices.b.behaviour.stop_after = devices.b.responses
    await select(devices.engine, devices.a_if[1])
    await select(devices.engine, devices.a_if[2])
    await select(devices.engine, devices.b_if[1])
    done = await devices.cycle()
    s = done.summary
    assert s["interfaces_selected"] == 3 and s["interfaces_sampled"] == 2
    assert s["samples_by_status"] == {"ok": 2}
    assert s["interfaces_not_sampled"] == {"no_response": 1}
    outcomes = sorted(tuple(d["query_outcomes"].items()) for d in s["devices"])
    assert outcomes == [(("no_response", 1),), (("ok", 1),)]
    assert s["reported_datagrams"] == sum(q["request_count"] for q in done.queries)
    assert s["duration_s"] >= 0
    # No reached-device record for a polling run (collection-records delta).
    assert (
        await rows(devices.engine, "SELECT id FROM run_devices WHERE run_id = :r", r=done.run_id)
        == []
    )


# --- 3.3 polling never writes to the inventory --------------------------------------------------

INVENTORY_TABLES = (
    "devices",
    "interfaces",
    "device_addresses",
    "neighbor_entries",
    "ip_mac_entries",
)


async def test_polling_never_writes_inventory_tables(devices: Devices) -> None:
    async def inventory() -> dict[str, list]:
        found = {}
        for table in INVENTORY_TABLES:
            found[table] = await rows(devices.engine, f"SELECT * FROM {table} ORDER BY id")  # noqa: S608
        found["latest_ifxtable"] = await rows(
            devices.engine,
            "SELECT id FROM snmp_queries WHERE mib_object = 'IF-MIB::ifXTable'"
            " AND outcome IN ('ok', 'empty') AND rejected_count = 0"
            " ORDER BY started_at DESC, id DESC LIMIT 1",
        )
        return found

    before = await inventory()
    for i in (1, 2, 3):
        await select(devices.engine, devices.a_if[i])
    await select(devices.engine, devices.b_if[1])
    for _ in range(2):
        assert (await devices.cycle()).status == "completed"
    after = await inventory()
    assert after == before  # last seen times, presence sources and latest query unchanged
    store = devices.engine
    interfaces = await rows(
        store,
        "SELECT ext_last_query_id, ext_last_seen_at FROM interfaces WHERE id = :i",
        i=devices.a_if[1],
    )
    assert interfaces[0]["ext_last_query_id"] == before["latest_ifxtable"][0]["id"]


# --- SNMPv3 against the lab ----------------------------------------------------------------------


@pytest.mark.lab
async def test_cycle_with_snmpv3_against_the_lab(
    engine: AsyncEngine, secret_key: str, discovery_lab: DiscoveryLab
) -> None:
    silent = ScriptedAgent({}, community=discovery_lab.community, behaviour=Behaviour(stop_after=0))
    async with silent:
        network = Network(dict(discovery_lab.ports), default=silent.port)
        found = await discover(
            engine, secret_key, network,
            credential={"version": "2c", "community": discovery_lab.community},
            seeds=["10.99.0.2", "10.99.0.3"], snmp_limits=SnmpLimits(timeout=2, retries=0),
        )  # fmt: skip
        assert found.status == "completed"
        await set_scope(engine, [LAB])
        sw1, sw2 = (
            await interfaces_of(engine, "10.99.0.2"),
            await interfaces_of(engine, "10.99.0.3"),
        )
        for interface_id in (sw1[501], sw1[502], sw2[1]):
            await select(engine, interface_id)
        await save_credential(
            engine, secret_key,
            {"version": "3", "user": discovery_lab.v3_user, "level": "authPriv",
             "auth_protocol": "SHA-256", "auth_key": discovery_lab.v3_auth_key,
             "priv_protocol": "AES-128", "priv_key": discovery_lab.v3_priv_key},
        )  # fmt: skip
        done = await cycle(
            engine, secret_key, network, snmp_limits=SnmpLimits(timeout=2, retries=0),
            v3_context=discovery_lab.community,
        )  # fmt: skip
    assert done.status == "completed"
    widths = sorted((s["counter_width"], s["status"]) for s in done.samples)
    # lab-sw-01: 64-bit, no ifCounterDiscontinuityTime (partial); lab-sw-02: 32-bit fallback.
    assert widths == [(32, "partial"), (64, "partial"), (64, "partial")]
    assert [
        q["mib_object"] for q in done.queries if q["device_id"] == done.samples[-1]["device_id"]
    ]
    calls = len(done.queries)
    s = done.summary
    assert s["budget_consumed"] == s["reported_datagrams"] + calls  # one engine discovery per call
    report("SNMPv3 lab: lab-sw-01 x2, lab-sw-02 x1", done)


# --- 3.4 canary ----------------------------------------------------------------------------


async def test_canary_community_never_leaves_a_failing_cycle(
    engine: AsyncEngine,
    store_settings: Settings,
    secret_key: str,
    canaries: Canaries,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    community = "canary-" + secrets.token_hex(12)
    configure_logging("DEBUG", [*store_settings.secret_values(), *canaries.all()])
    caplog.set_level(logging.DEBUG)
    addresses = {"timeout": "10.99.0.31", "error": "10.99.0.32", "garbage": "10.99.0.33"}
    agents = {
        name: ScriptedAgent(counter_device(f"sw-{name}", 1), community=community)
        for name in addresses
    }
    silent = ScriptedAgent({}, community=community, behaviour=Behaviour(stop_after=0))
    async with agents["timeout"], agents["error"], agents["garbage"], silent:
        network = Network({addresses[n]: agents[n].port for n in addresses}, default=silent.port)
        found = await discover(
            engine, secret_key, network, credential={"version": "2c", "community": community},
            seeds=list(addresses.values()), snmp_limits=FAST,
        )  # fmt: skip
        assert found.status == "completed"
        await set_scope(engine, [LAB])
        for address in addresses.values():
            [interface_id] = (await interfaces_of(engine, address)).values()
            await select(engine, interface_id)
        # Now each device fails in its own way.
        agents["timeout"].behaviour.stop_after = agents["timeout"].responses
        agents["error"].behaviour.error_status = "genErr"
        agents["error"].behaviour.error_after = agents["error"].responses
        agents["garbage"].behaviour.garbage = True
        done = await cycle(engine, secret_key, network)
    assert done.status == "completed"
    # The library drops a datagram it cannot decode, so the malformed answer ends
    # as a timeout, like the silent device; the error status is an error.
    outcomes = sorted(q["outcome"] for q in done.queries)
    assert outcomes == ["error", "no_response", "no_response"]
    assert agents["garbage"].responses > 0  # it did answer, with garbage
    texts = [
        caplog.text,
        capsys.readouterr().err,
        json.dumps(done.record["parameters"]),
        json.dumps(done.record["summary"]),
        json.dumps(done.queries, default=str),
        json.dumps(done.samples, default=str),
        await all_rows_text(engine),
    ]
    for output in texts:
        assert community not in output
        canaries.assert_absent(output)
        assert secret_key not in output
    report("canary: timeout, genErr and malformed datagram", done)


async def test_reading_a_cycle_back(devices: Devices) -> None:
    await select(devices.engine, devices.a_if[1])
    run_id = await create(devices.engine)
    done = await run(devices.engine, devices.secret_key, devices.network, run_id)
    again = await read(devices.engine, run_id, done.status)
    assert again.samples == done.samples and again.record["kind"] == "polling"
    assert done.samples[0]["sys_uptime"] == 8_640_000  # sysUpTime.0 is in every request


# --- The store refuses mismatched samples (RF-28 scenarios) -------------------------------------


async def test_store_refuses_a_sample_of_another_device_or_run(devices: Devices) -> None:
    from netscanner.store.errors import StoreError
    from netscanner.store.service import Store

    selection = await select(devices.engine, devices.a_if[1])
    done = await devices.cycle()
    [query] = done.queries
    [b_device] = {
        r["device_id"]
        for r in await rows(
            devices.engine,
            "SELECT device_id FROM device_addresses WHERE host(address) = :a",
            a=B,
        )
    }
    row = {**{k: done.samples[0][k] for k in (
        "interface_id", "selection_id", "sampled_at", "sys_uptime", "counter_width", "in_octets",
        "out_octets", "in_errors", "out_errors", "in_discards", "out_discards", "oper_status",
        "discontinuity_time", "speed_bps", "if_type", "speed_query_id", "status")}}  # fmt: skip
    row["in_octets"], row["out_octets"] = int(row["in_octets"]), int(row["out_octets"])
    store = Store(devices.engine)
    before = len(await rows(devices.engine, "SELECT id FROM interface_samples"))
    with pytest.raises(StoreError, match="run and the device of its query"):
        await store.store_samples(query["id"], done.run_id, b_device, [row])  # lab-sw-02
    other_run = await create(devices.engine)
    with pytest.raises(StoreError, match="run and the device of its query"):
        await store.store_samples(query["id"], other_run, query["device_id"], [row])
    assert len(await rows(devices.engine, "SELECT id FROM interface_samples")) == before
    assert selection == row["selection_id"]


# --- Failures of one device and cancellation (D3, D6) -----------------------------------------


async def test_unexpected_failure_of_one_device_is_isolated(
    devices: Devices,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    from netscanner.polling import cycle as cycle_module

    canary = "device-canary-" + secrets.token_hex(8)
    real = cycle_module.sample_status

    def failing(values: dict) -> str:
        if values.get("in_octets") is not None and values["in_octets"] >= HC_IN:  # sw-a only
            raise LookupError(f"unexpected value {canary}", canary)
        return real(values)

    monkeypatch.setattr(cycle_module, "sample_status", failing)
    caplog.set_level(logging.DEBUG)
    for i in (1, 2):
        await select(devices.engine, devices.a_if[i])
    b_selection = await select(devices.engine, devices.b_if[1])
    done = await devices.cycle()
    assert done.status == "completed"
    assert [s["selection_id"] for s in done.samples] == [b_selection]  # sw-b still sampled
    s = done.summary
    assert s["interfaces_not_sampled"] == {"internal_error": 2}
    [error] = s["device_errors"]
    assert (error["stage"], error["exception"]) == ("parse", "LookupError")
    assert set(error) == {"device_id", "stage", "exception"}
    for output in (
        caplog.text,
        capsys.readouterr().err,
        json.dumps(s),
        await all_rows_text(devices.engine),
    ):
        assert canary not in output
    report("one device failing at parse", done)


async def test_failure_inside_a_store_transaction_leaves_the_others_storing(
    devices: Devices, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = store_polling.store_samples
    a_device: list[int] = []

    async def failing(conn, query_id, run_id, device_id, rows_):
        result = await real(conn, query_id, run_id, device_id, rows_)  # rows written...
        if device_id in a_device:
            raise RuntimeError("after writing")  # ...then the transaction is rolled back
        return result

    monkeypatch.setattr(store_polling, "store_samples", failing)
    await select(devices.engine, devices.a_if[1])
    await select(devices.engine, devices.b_if[1])
    [a_row] = await rows(
        devices.engine,
        "SELECT device_id FROM device_addresses WHERE host(address) = :a AND source = 'management'",
        a=A,
    )
    a_device.append(a_row["device_id"])
    done = await devices.cycle()
    assert done.status == "completed"
    # Only sw-b's sample: sw-a's insert was rolled back with its transaction.
    [sample] = done.samples
    assert sample["device_id"] not in a_device
    [error] = done.summary["device_errors"]
    assert (error["stage"], error["exception"]) == ("store_samples", "RuntimeError")
    # sw-a's query record was its own committed transaction; the database is usable.
    assert any(q["device_id"] in a_device for q in done.queries)
    monkeypatch.setattr(store_polling, "store_samples", real)
    assert len((await devices.cycle()).samples) == 2


async def test_database_error_fails_the_cycle(
    devices: Devices, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy.exc import OperationalError

    from netscanner.polling import cycle as cycle_module

    def failing(values: dict) -> str:
        raise OperationalError("SELECT 1", {}, Exception("database gone"))

    monkeypatch.setattr(cycle_module, "sample_status", failing)
    await select(devices.engine, devices.a_if[1])
    done = await devices.cycle()
    assert (done.status, done.record["error_category"]) == ("failed", "database_error")


async def test_cancellation_mid_cycle_propagates(devices: Devices) -> None:
    import asyncio

    from netscanner.polling.cycle import execute_cycle
    from netscanner.store.service import Store

    from .discovery_run import lab_client

    devices.a.behaviour.delay = 2.0  # a request stays in flight
    for i in (1, 2):
        await select(devices.engine, devices.a_if[i])
    await select(devices.engine, devices.b_if[1])
    run_id = await create(devices.engine)
    store = Store(devices.engine)
    assert await store.claim_pending_run(("polling",)) == run_id
    client, resolver = lab_client(
        devices.engine, devices.secret_key, devices.network,
        snmp_limits=SnmpLimits(timeout=5, retries=0),
    )  # fmt: skip
    before = devices.a.requests
    task = asyncio.create_task(execute_cycle(store, client, resolver, run_id))
    while devices.a.requests == before:  # noqa: ASYNC110 - waits for the request in flight
        await asyncio.sleep(0.02)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    [record] = await rows(devices.engine, "SELECT * FROM collection_runs WHERE id = :r", r=run_id)
    # Not closed, not failed, no internal_error: the next start marks it interrupted.
    assert (record["status"], record["summary"], record["error_category"]) == (
        "running",
        None,
        None,
    )
    assert await store.mark_interrupted_runs() == [run_id]


async def test_batches_without_answer_and_batches_skipped(devices: Devices) -> None:
    devices.a.behaviour.stop_after = devices.a.responses
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    done = await devices.cycle(max_varbinds=17)  # two interfaces per batch: two batches
    s = done.summary
    assert s["no_response_batches"] == {"not_answered": 1, "skipped": 1}
    assert s["interfaces_not_sampled"] == {"no_response": 4}
    assert done.samples == [] and len(done.queries) == 1 and done.datagrams == 1
    report("silent device, two batches", done)

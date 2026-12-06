# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Discovery of the forwarding tables against scripted agents (add-host-location D1, D2, D17).

Every run goes through the real path (encrypted credential, pending run, the
runner, the engine and ``PySnmpClient``). Addresses are from the lab range,
MAC addresses are locally administered and names are fictitious.
"""

from __future__ import annotations

import secrets
from typing import Any

import pytest
from pysnmp.proto import rfc1902, rfc1905
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.snmp.tables import get_table
from netscanner.snmp.walker import SnmpLimits
from netscanner.store.runs import RunLimits

from .conftest import all_rows_text
from .discovery_run import Network, Run, discover
from .snmp_agent import Behaviour, ScriptedAgent
from .test_discovery_runs import cdp_neighbour, device

pytestmark = pytest.mark.db

A, B, C = "10.99.0.21", "10.99.0.22", "10.99.0.23"
COMMUNITY = "scripted-" + secrets.token_hex(4)
FAST = SnmpLimits(timeout=0.3, retries=0)

BRIDGE_PORTS = "BRIDGE-MIB::dot1dBasePortTable"
IF_STACK = "IF-MIB::ifStackTable"
QBRIDGE = "Q-BRIDGE-MIB::dot1qTpFdbTable"
BRIDGE = "BRIDGE-MIB::dot1dTpFdbTable"
VLANS = "Q-BRIDGE-MIB::dot1qVlanCurrentTable"
FORWARDING = (BRIDGE_PORTS, IF_STACK, QBRIDGE, BRIDGE, VLANS)


def entry_oid(mib_object: str) -> tuple[int, ...]:
    return get_table(mib_object).oid


def macs(n: int) -> list[tuple[int, ...]]:
    return [(2, 0, 0, 0, 0, 0x10 + i) for i in range(n)]


def bridge_ports(ports: int = 3) -> dict:
    root = entry_oid(BRIDGE_PORTS)
    data: dict = {}
    for p in range(1, ports + 1):
        data[(*root, 1, p)] = rfc1902.Integer32(p)
        data[(*root, 2, p)] = rfc1902.Integer32(p)  # bridge port p is ifIndex p
    return data


def stack(pairs: list[tuple[int, int]]) -> dict:
    root = entry_oid(IF_STACK)
    return {(*root, 3, h, low): rfc1902.Integer32(1) for h, low in pairs}


def qbridge_fdb(n: int, fdb_id: int = 1, port: int = 1) -> dict:
    root = entry_oid(QBRIDGE)
    data: dict = {}
    for mac in macs(n):
        data[(*root, 2, fdb_id, *mac)] = rfc1902.Integer32(port)
        data[(*root, 3, fdb_id, *mac)] = rfc1902.Integer32(3)  # learned
    return data


def bridge_fdb(n: int, port: int = 2) -> dict:
    root = entry_oid(BRIDGE)
    data: dict = {}
    for mac in macs(n):
        data[(*root, 1, *mac)] = rfc1902.OctetString(bytes(mac))
        data[(*root, 2, *mac)] = rfc1902.Integer32(port)
        data[(*root, 3, *mac)] = rfc1902.Integer32(3)
    return data


def vlans() -> dict:
    root = entry_oid(VLANS)
    # TimeFilter 0 holds VLAN 10; the mark 4500 repeats it and must not be walked.
    return {
        (*root, 3, 0, 10): rfc1902.Unsigned32(1),
        (*root, 3, 4500, 10): rfc1902.Unsigned32(1),
    }


def empty(*mib_objects: str) -> dict:
    """GET answers that make a table without rows classify as ``empty``."""
    out: dict = {}
    for name in mib_objects:
        spec = get_table(name)
        out.update({spec.column_oid(c): rfc1905.noSuchInstance for c in spec.columns})
    return out


def chassis(last: int = 0x99) -> dict:
    """lldpLocalSystemData with a MAC address chassis identifier."""
    root = entry_oid("LLDP-MIB::lldpLocalSystemData")
    return {
        (*root, 1, 0): rfc1902.Integer32(4),
        (*root, 2, 0): rfc1902.OctetString(bytes([2, 0, 0, 0, 0, last])),
    }


def switch(
    *,
    fdb: dict | None = None,
    layers: dict | None = None,
    extra: dict | None = None,
    ports: bool = True,
) -> dict:
    data = device("sw-a", interfaces=3)
    if ports:
        data.update(bridge_ports())
    data.update(stack([(1, 0), (2, 0), (3, 0)]) if layers is None else layers)
    data.update(qbridge_fdb(2) if fdb is None else fdb)
    data.update(vlans())
    data.update(extra or {})
    return data


def agent(data: dict, behaviour: Behaviour | None = None) -> ScriptedAgent:
    return ScriptedAgent(data, community=COMMUNITY, behaviour=behaviour or Behaviour())


def credential() -> dict:
    return {"version": "2c", "community": COMMUNITY}


@pytest.fixture
def secret_key(store_settings: Settings) -> str:
    return store_settings.secret_key.get_secret_value()


@pytest.fixture
async def silent() -> Any:
    quiet = ScriptedAgent({}, community=COMMUNITY, behaviour=Behaviour(stop_after=0))
    async with quiet:
        yield quiet


async def rows(engine: AsyncEngine, sql: str, **params: object) -> list[dict]:
    async with engine.connect() as conn:
        return [dict(r) for r in (await conn.execute(text(sql), params)).mappings()]


async def run_on(
    engine: AsyncEngine,
    secret_key: str,
    silent: ScriptedAgent,
    data: dict,
    behaviour: Behaviour | None = None,
    **options: Any,
) -> Run:
    async with agent(data, behaviour) as a:
        network = Network({A: a.port}, default=silent.port)
        return await discover(
            engine,
            secret_key,
            network,
            credential=credential(),
            seeds=[A],
            snmp_limits=FAST,
            **options,
        )


async def outcomes(run: Run) -> dict[str, tuple[str, str | None]]:
    return {
        q["mib_object"]: (q["outcome"], q["error_category"])
        for q in await run.queries()
        if q["mib_object"] in FORWARDING
    }


async def attempt(run: Run) -> dict:
    [found] = await rows(
        run.engine,
        "SELECT a.status, a.detail, q.mib_object FROM fdb_attempts a"
        " LEFT JOIN snmp_queries q ON q.id = a.query_id WHERE a.run_id = :r",
        r=run.run_id,
    )
    return found


async def requests_before(run: Run, mib_object: str, address: str = A) -> int:
    """Requests (all answered: no retries, no loss) sent to ``address`` before ``mib_object``."""
    before = 0
    for q in await run.queries():
        if q["target_address"] != address:
            continue
        if q["mib_object"] == mib_object:
            return before
        before += q["request_count"]
    raise AssertionError(f"{mib_object} was not queried")


def query_id(queries: list[dict], mib_object: str, address: str = A) -> int:
    [found] = [
        q["id"] for q in queries if q["mib_object"] == mib_object and q["target_address"] == address
    ]
    return found


async def entries(run: Run) -> list[dict]:
    return await rows(
        run.engine,
        "SELECT mac_address::text AS mac, fdb_id, bridge_port, if_index, vlan_id, vlan_failure,"
        " port_if_index, stack_failure, entry_last_query_id, entry_last_complete_query_id"
        " FROM fdb_entries ORDER BY mac_address, bridge_port",
    )


# --- Forwarding tables -------------------------------------------------------


async def test_switch_with_q_bridge(engine: AsyncEngine, secret_key: str, silent: Any) -> None:
    run = await run_on(engine, secret_key, silent, switch())
    assert run.status == "completed"
    assert await outcomes(run) == {
        BRIDGE_PORTS: ("ok", None),
        IF_STACK: ("ok", None),
        QBRIDGE: ("ok", None),
        VLANS: ("ok", None),  # dot1dTpFdbTable is not read: Q-BRIDGE-MIB gave rows
    }
    vlan_query = next(q for q in await run.queries() if q["mib_object"] == VLANS)
    assert vlan_query["row_count"] == 1  # only TimeFilter 0
    stored = await entries(run)
    assert [(e["mac"], e["fdb_id"], e["if_index"], e["vlan_id"]) for e in stored] == [
        ("02:00:00:00:00:10", 1, 1, 10),
        ("02:00:00:00:00:11", 1, 1, 10),
    ]
    assert all((e["port_if_index"], e["stack_failure"]) == (1, None) for e in stored)
    assert await attempt(run) == {"status": "complete", "detail": None, "mib_object": QBRIDGE}
    summary = (await run.run())["summary"]
    assert summary["fdb_row_limits"] == [] and "fdb_max_rows" not in summary["limits_reached"]
    assert summary["fdb_max_rows"] == 50_000  # the effective setting, the default here


async def test_bridge_mib_fallback(engine: AsyncEngine, secret_key: str, silent: Any) -> None:
    run = await run_on(engine, secret_key, silent, switch(fdb=bridge_fdb(2)))
    found = await outcomes(run)
    assert (found[QBRIDGE][0], found[BRIDGE][0]) == ("not_available", "ok")
    assert VLANS not in found
    stored = await entries(run)
    assert [(e["fdb_id"], e["if_index"], e["vlan_failure"]) for e in stored] == [
        (None, 2, "bridge_mib"),
        (None, 2, "bridge_mib"),
    ]
    assert await attempt(run) == {"status": "complete", "detail": None, "mib_object": BRIDGE}


async def test_no_forwarding_table(engine: AsyncEngine, secret_key: str, silent: Any) -> None:
    run = await run_on(engine, secret_key, silent, switch(fdb={}))
    found = await outcomes(run)
    assert (found[QBRIDGE][0], found[BRIDGE][0]) == ("not_available", "not_available")
    assert VLANS not in found and await entries(run) == []
    assert await attempt(run) == {"status": "not_available", "detail": None, "mib_object": BRIDGE}


async def test_empty_forwarding_tables_make_earlier_entries_absent(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    first = await run_on(engine, secret_key, silent, switch())
    second = await run_on(
        engine,
        secret_key,
        silent,
        switch(fdb={}),
        Behaviour(get_override=empty(QBRIDGE, BRIDGE)),
    )
    found = await outcomes(second)
    assert (found[QBRIDGE][0], found[BRIDGE][0]) == ("empty", "empty")
    assert VLANS not in found
    assert await attempt(second) == {"status": "complete", "detail": None, "mib_object": BRIDGE}
    # The entries of the first run are kept, confirmed by its query only.
    first_q = next(q["id"] for q in await first.queries() if q["mib_object"] == QBRIDGE)
    assert {e["entry_last_complete_query_id"] for e in await entries(second)} == {first_q}
    latest = next(q["id"] for q in await second.queries() if q["mib_object"] == QBRIDGE)
    assert latest != first_q  # the latest complete Q-BRIDGE query no longer confirms them


async def test_empty_q_bridge_and_no_bridge_mib(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    run = await run_on(
        engine, secret_key, silent, switch(fdb={}), Behaviour(get_override=empty(QBRIDGE))
    )
    found = await outcomes(run)
    assert (found[QBRIDGE][0], found[BRIDGE][0]) == ("empty", "not_available")
    # The empty Q-BRIDGE answer is complete: it is the attempt's query.
    assert await attempt(run) == {"status": "complete", "detail": None, "mib_object": QBRIDGE}


async def test_forwarding_table_without_answer(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    run = await run_on(
        engine,
        secret_key,
        silent,
        switch(),
        Behaviour(silent_under=(entry_oid(QBRIDGE), 0)),
    )
    assert run.status == "completed"
    found = await outcomes(run)
    assert found[QBRIDGE][0] == "no_response" and BRIDGE not in found and VLANS not in found
    assert await entries(run) == []
    assert await attempt(run) == {"status": "no_response", "detail": None, "mib_object": QBRIDGE}


async def test_forwarding_table_cut_in_the_middle(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    run = await run_on(
        engine,
        secret_key,
        silent,
        switch(fdb=qbridge_fdb(40)),
        # The port column is whole; the status column stops after one answer.
        Behaviour(silent_under=(get_table(QBRIDGE).column_oid("dot1qTpFdbStatus"), 1)),
    )
    found = await outcomes(run)
    assert found[QBRIDGE] == ("partial", "timeout")
    stored = await entries(run)
    assert 0 < len(stored) < 40
    assert all(e["entry_last_complete_query_id"] is None for e in stored)  # no absence confirmed
    assert await attempt(run) == {"status": "partial", "detail": "timeout", "mib_object": QBRIDGE}


async def test_row_limit(engine: AsyncEngine, secret_key: str, silent: Any) -> None:
    async with agent(switch(fdb=qbridge_fdb(5))) as a, agent(device("sw-c")) as c:
        network = Network({A: a.port, C: c.port}, default=silent.port)
        run = await discover(
            engine,
            secret_key,
            network,
            credential=credential(),
            seeds=[A, C],
            snmp_limits=FAST,
            fdb_max_rows=3,
        )
    assert run.status == "completed"
    found = await outcomes(run)
    assert found[QBRIDGE] == ("partial", "row_limit")
    assert len(await entries(run)) == 3
    summary = (await run.run())["summary"]
    assert summary["limits_reached"] == ["fdb_max_rows"]
    assert summary["fdb_max_rows"] == 3
    assert summary["fdb_row_limits"] == [{"target_address": A, "mib_object": QBRIDGE}]
    by_address = await run.by_address()
    assert by_address[C]["device_id"] is not None  # the limit does not stop the run
    attempts = await rows(
        engine,
        "SELECT a.status, a.detail, q.mib_object FROM fdb_attempts a"
        " LEFT JOIN snmp_queries q ON q.id = a.query_id WHERE a.run_id = :r ORDER BY a.status",
        r=run.run_id,
    )
    # lab-like sw-c has no bridge ports.
    assert attempts == [
        {"status": "not_bridge", "detail": None, "mib_object": None},
        {"status": "partial", "detail": "row_limit", "mib_object": QBRIDGE},
    ]


async def test_row_limit_leaves_the_other_limits_unchanged(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    # A reaches the row limit and advertises B; C is the second seed. With one
    # device allowed, C and B are skipped by max_devices whether or not the
    # row limit was reached first: it changes nothing for the later candidates.
    limits = RunLimits(max_candidates=4096, max_devices=1, max_datagrams=50_000)
    data = switch(fdb=qbridge_fdb(5), extra=cdp_neighbour(1, 7, B, "sw-b"))
    skips = []
    for fdb_max_rows in (3, None):
        async with agent(data) as a, agent(device("sw-c")) as c:
            network = Network({A: a.port, C: c.port}, default=silent.port)
            run = await discover(
                engine,
                secret_key,
                network,
                credential=credential(),
                seeds=[A, C],
                snmp_limits=FAST,
                limits=limits,
                fdb_max_rows=fdb_max_rows,
            )
        found = await run.by_address()
        skips.append({address: found[address]["skip_reason"] for address in (A, B, C)})
        summary = (await run.run())["summary"]
        expected = ["fdb_max_rows", "max_devices"] if fdb_max_rows else ["max_devices"]
        assert sorted(summary["limits_reached"]) == expected
    assert skips[0] == skips[1] == {A: None, B: "limit_reached", C: "limit_reached"}


# --- Bridge gate ---------------------------------------------------------------


@pytest.mark.parametrize("ports", ["not_available", "empty"])
async def test_device_that_is_not_a_bridge(
    engine: AsyncEngine, secret_key: str, silent: Any, ports: str
) -> None:
    data = device("rt-a", interfaces=2)
    behaviour = Behaviour(get_override=empty(BRIDGE_PORTS)) if ports == "empty" else None
    run = await run_on(engine, secret_key, silent, data, behaviour)
    assert await outcomes(run) == {BRIDGE_PORTS: (ports, None)}
    assert await attempt(run) == {"status": "not_bridge", "detail": None, "mib_object": None}


async def test_bridge_port_table_without_answer(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    behaviour = Behaviour(silent_under=(entry_oid(BRIDGE_PORTS), 0))
    run = await run_on(engine, secret_key, silent, switch(), behaviour)
    found = await outcomes(run)
    assert list(found) == [BRIDGE_PORTS] and found[BRIDGE_PORTS][0] == "no_response"
    # A silence is not taken for a device without forwarding tables.
    assert await attempt(run) == {
        "status": "no_response",
        "detail": None,
        "mib_object": BRIDGE_PORTS,
    }


async def test_bridge_port_table_with_an_error(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    measured = await run_on(engine, secret_key, silent, switch())
    before = await requests_before(measured, BRIDGE_PORTS)
    behaviour = Behaviour(error_status="genErr", error_after=before)
    run = await run_on(engine, secret_key, silent, switch(), behaviour)
    assert await outcomes(run) == {BRIDGE_PORTS: ("error", "error_status:genErr")}
    assert await attempt(run) == {
        "status": "error",
        "detail": "error_status:genErr",
        "mib_object": BRIDGE_PORTS,
    }


# --- Interface stack table ---------------------------------------------------------


@pytest.mark.parametrize(
    ("layers", "behaviour", "outcome", "stack_failure"),
    [
        pytest.param({}, Behaviour(get_override=empty(IF_STACK)), "empty", None, id="empty"),
        pytest.param({}, None, "not_available", "stack_table_unavailable", id="not-available"),
        pytest.param(
            stack([(1, 0), (2, 0), (3, 0)]),
            Behaviour(silent_under=(entry_oid(IF_STACK), 0)),
            "no_response",
            "stack_table_unavailable",
            id="no-response",
        ),
        pytest.param(
            stack([(h, 0) for h in range(1, 60)]),
            Behaviour(silent_under=(entry_oid(IF_STACK), 1)),
            "partial",
            None,  # the walk went past interface 1: its rows are all known
            id="partial",
        ),
    ],
)
async def test_interface_stack_outcomes(
    engine: AsyncEngine,
    secret_key: str,
    silent: Any,
    layers: dict,
    behaviour: Behaviour | None,
    outcome: str,
    stack_failure: str | None,
) -> None:
    run = await run_on(engine, secret_key, silent, switch(layers=layers), behaviour)
    found = await outcomes(run)
    assert found[IF_STACK][0] == outcome
    # The forwarding table is still read.
    assert found[QBRIDGE] == ("ok", None)
    stored = await entries(run)
    assert len(stored) == 2
    assert {(e["port_if_index"], e["stack_failure"]) for e in stored} == {(1, stack_failure)}
    assert await attempt(run) == {"status": "complete", "detail": None, "mib_object": QBRIDGE}


# --- Budget ----------------------------------------------------------------------


async def test_budget_running_out_before_the_forwarding_tables(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    measured = await run_on(engine, secret_key, silent, switch())
    before = 0
    for q in await measured.queries():
        if q["mib_object"] == BRIDGE_PORTS:
            break
        before += q["request_count"]
    limits = RunLimits(max_candidates=4096, max_devices=256, max_datagrams=before)
    run = await run_on(engine, secret_key, silent, switch(), limits=limits)
    assert run.status == "completed"
    assert await outcomes(run) == {}  # none of them was sent
    summary = (await run.run())["summary"]
    assert "max_datagrams" in summary["limits_reached"]
    assert await attempt(run) == {
        "status": "skipped",
        "detail": "max_datagrams",
        "mib_object": None,
    }


# --- Isolated exceptions ------------------------------------------------------------


async def test_exception_before_the_forwarding_tables_gives_a_fixed_code(
    engine: AsyncEngine, secret_key: str, silent: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    canary = "fdb-canary-" + secrets.token_hex(8)

    class CanaryTypeError(Exception):
        pass

    def failing(result: object) -> list[dict]:
        raise CanaryTypeError(f"unexpected row {canary}", canary)

    from netscanner.discovery import mapping

    monkeypatch.setattr(mapping, "bridge_port_rows", failing)
    run = await run_on(engine, secret_key, silent, switch())
    assert run.status == "completed"
    assert await attempt(run) == {"status": "error", "detail": "exception", "mib_object": None}
    [row] = await rows(
        engine, "SELECT a::text AS row FROM fdb_attempts a WHERE a.run_id = :r", r=run.run_id
    )
    # Neither the message nor the exception's type reaches the attempt.
    assert canary not in row["row"] and "CanaryTypeError" not in row["row"]
    assert canary not in await all_rows_text(engine)


# --- Several runs and several addresses of one device -------------------------------


async def test_attempts_of_one_device_over_four_runs(
    engine: AsyncEngine, secret_key: str, silent: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    from netscanner.discovery import mapping

    def failing(result: object) -> list[dict]:
        raise LookupError("unexpected row")

    first = await run_on(engine, secret_key, silent, switch())
    after_first = await entries(first)
    first_q = query_id(await first.queries(), QBRIDGE)
    assert {e["entry_last_complete_query_id"] for e in after_first} == {first_q}

    with monkeypatch.context() as patched:  # run 2: an exception in the forwarding read
        patched.setattr(mapping, "dot1q_fdb_rows", failing)
        second = await run_on(engine, secret_key, silent, switch())
    assert await attempt(second) == {"status": "error", "detail": "exception", "mib_object": None}
    assert await entries(second) == after_first  # nothing confirmed, nothing removed

    third = await run_on(engine, secret_key, silent, switch(ports=False))  # run 3: no bridge
    assert await attempt(third) == {"status": "not_bridge", "detail": None, "mib_object": None}
    assert await entries(third) == after_first

    fourth = await run_on(engine, secret_key, silent, switch())
    fourth_q = query_id(await fourth.queries(), QBRIDGE)
    assert await attempt(fourth) == {"status": "complete", "detail": None, "mib_object": QBRIDGE}
    updated = await entries(fourth)
    assert len(updated) == len(after_first)  # the history is kept, the entries updated
    assert {(e["entry_last_query_id"], e["entry_last_complete_query_id"]) for e in updated} == {
        (fourth_q, fourth_q)
    }
    statuses = await rows(engine, "SELECT status FROM fdb_attempts ORDER BY run_id")
    assert [s["status"] for s in statuses] == ["complete", "error", "not_bridge", "complete"]


async def test_device_reached_by_a_second_address(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    # A and C report the same chassis: one device. At A the bridge port table
    # gives an error; C, advertised by A, is read at the next level.
    at_a = switch(extra=chassis() | cdp_neighbour(1, 7, C, "sw-a"))
    measured = await run_on(engine, secret_key, silent, at_a)
    before = await requests_before(measured, BRIDGE_PORTS)
    async with (
        agent(at_a, Behaviour(error_status="genErr", error_after=before)) as a,
        agent(switch(extra=chassis())) as c,
    ):
        network = Network({A: a.port, C: c.port}, default=silent.port)
        run = await discover(
            engine, secret_key, network, credential=credential(), seeds=[A], snmp_limits=FAST
        )
    queries = await run.queries()
    by = {(q["target_address"], q["mib_object"]): q["outcome"] for q in queries}
    assert by[(A, BRIDGE_PORTS)] == "error" and (A, QBRIDGE) not in by
    assert by[(C, QBRIDGE)] == "ok"
    devices = {r["device_id"] for r in await run.devices() if r["device_id"]}
    assert len(devices) == 1
    found = await rows(
        engine,
        "SELECT status, detail, query_id FROM fdb_attempts WHERE run_id = :r",
        r=run.run_id,
    )
    # The complete read replaces the error, and cites the query that stored the entries.
    c_q = query_id(queries, QBRIDGE, C)
    assert found == [{"status": "complete", "detail": None, "query_id": c_q}]
    assert {e["entry_last_complete_query_id"] for e in await entries(run)} == {c_q}


async def test_device_not_read_again_after_a_complete_read(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    # Both addresses answer completely; the second one does not walk the tables again.
    at_a = switch(extra=chassis() | cdp_neighbour(1, 7, C, "sw-a"))
    async with agent(at_a) as a, agent(switch(extra=chassis())) as c:
        network = Network({A: a.port, C: c.port}, default=silent.port)
        run = await discover(
            engine, secret_key, network, credential=credential(), seeds=[A], snmp_limits=FAST
        )
    queries = await run.queries()
    assert [q["target_address"] for q in queries if q["mib_object"] in FORWARDING] == [A] * 4
    assert any(q["target_address"] == C for q in queries)  # C was queried
    assert await attempt(run) == {"status": "complete", "detail": None, "mib_object": QBRIDGE}


# --- Devices that do not answer the run ----------------------------------------------


async def test_known_device_that_does_not_answer(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    first = await run_on(engine, secret_key, silent, switch())
    network = Network({}, default=silent.port)  # nothing answers at A any more
    second = await discover(
        engine, secret_key, network, credential=credential(), seeds=[A], snmp_limits=FAST
    )
    [device_id] = {r["device_id"] for r in await first.devices() if r["device_id"]}
    found = await rows(
        engine,
        "SELECT device_id, status, query_id FROM fdb_attempts WHERE run_id = :r",
        r=second.run_id,
    )
    assert found == [{"device_id": device_id, "status": "no_response", "query_id": None}]


async def test_unknown_address_that_does_not_answer(
    engine: AsyncEngine, secret_key: str, silent: Any
) -> None:
    network = Network({}, default=silent.port)
    run = await discover(
        engine, secret_key, network, credential=credential(), seeds=[A], snmp_limits=FAST
    )
    assert await rows(engine, "SELECT * FROM fdb_attempts WHERE run_id = :r", r=run.run_id) == []

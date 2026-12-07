# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Storage of forwarding entries and aggregate members (add-host-location D3, D16).

The switch mirrors the synthetic lab-sw-01: bridge port n is ifIndex 500 + n,
bridge port 24 is the logical unit 550 over 524, bridge port 25 the aggregate
560 (ieee8023adLag) over 525 and 526. MAC addresses are locally administered.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.store.errors import StoreError
from netscanner.store.models import (
    AGGREGATE_MEMBER_GROUP,
    FDB_GROUPS,
    aggregate_members,
    fdb_attempts,
    fdb_entries,
    interfaces,
    snmp_queries,
)
from netscanner.store.observations import StoreResult
from netscanner.store.reading import _Reader
from netscanner.store.service import Store

from .conftest import T0, all_rows_text
from .store_lab import Lab

pytestmark = pytest.mark.db

QBRIDGE = "Q-BRIDGE-MIB::dot1qTpFdbTable"
BRIDGE = "BRIDGE-MIB::dot1dTpFdbTable"
BRIDGE_PORTS = "BRIDGE-MIB::dot1dBasePortTable"
VLAN_TABLE = "Q-BRIDGE-MIB::dot1qVlanCurrentTable"
STACK_TABLE = "IF-MIB::ifStackTable"

# ifIndex -> ifType: 6 ethernetCsmacd, 53 propVirtual, 161 ieee8023adLag.
IF_TYPES = {501: 6, 522: 6, 524: 6, 525: 6, 526: 6, 550: 53, 560: 161, 570: 53}
BRIDGE_PORT_ROWS = [
    {"bridge_port": 1, "if_index": 501},
    {"bridge_port": 22, "if_index": 522},
    {"bridge_port": 24, "if_index": 550},
    {"bridge_port": 25, "if_index": 560},
    {"bridge_port": 26, "if_index": 570},
    {"bridge_port": 27, "if_index": 999},  # no such interface
    {"bridge_port": 28, "if_index": None},
]
VLAN_ROWS = [
    {"vlan_id": 10, "fdb_id": 3},
    {"vlan_id": 20, "fdb_id": 4},
    {"vlan_id": 30, "fdb_id": 5},
    {"vlan_id": 31, "fdb_id": 5},  # shared VLAN learning
]


def _stack(*rows: tuple[int, int, Any]) -> list[dict[str, Any]]:
    return [{"higher_layer": h, "lower_layer": low, "status": s} for h, low, s in rows]


STACK_ROWS = _stack(
    (0, 550, 1),
    (0, 560, 1),
    (0, 570, 1),
    (501, 0, 1),
    (501, 522, 2),  # notInService: never a relation
    (524, 0, 1),
    (525, 0, 1),
    (526, 0, 1),
    (550, 524, 1),
    (560, 525, 1),
    (560, 526, 1),
    (570, 524, 1),  # a propVirtual interface over two ports: not an aggregate
    (570, 525, 1),
)


def mac(n: int) -> str:
    return f"02:00:00:00:00:{n:02x}"


def entry(n: int, bridge_port: int = 1, status: Any = 3, fdb_id: int | None = 3) -> dict:
    row = {"mac_address": mac(n), "bridge_port": bridge_port, "status": status}
    if fdb_id is not None:
        row["fdb_id"] = fdb_id
    return row


@pytest.fixture
def lab(store: Store, engine: AsyncEngine) -> Lab:
    return Lab(store, engine)


async def switch(lab: Lab) -> int:
    await lab.run()
    device = await lab.device()
    base = await lab.query("IF-MIB::ifTable", device=device)
    await lab.store.store_if_table(
        base, device, [{"if_index": i, "if_type": t} for i, t in IF_TYPES.items()]
    )
    return device


async def query(
    lab: Lab, mib_object: str, device: int, outcome: str, at: timedelta, rows: int = 1
) -> int:
    extra: dict[str, Any] = {}
    if outcome in ("not_available", "empty"):
        extra["indicator"] = "noSuchObject" if outcome == "not_available" else "end_of_subtree"
    if outcome in ("not_available", "no_response", "empty"):
        rows = 0
    return await lab.query(mib_object, device=device, outcome=outcome, at=at, rows=rows, **extra)


async def walk(
    lab: Lab,
    device: int,
    rows: list[dict],
    *,
    at: timedelta = timedelta(0),
    new_run: bool = False,
    mib_object: str = QBRIDGE,
    outcome: str = "ok",
    vlans: list[dict] | None = VLAN_ROWS,
    vlan_outcome: str = "ok",
    stack: list[dict] | None = STACK_ROWS,
    stack_outcome: str = "ok",
) -> tuple[int, StoreResult]:
    """One discovery read of the device's forwarding table and its companions."""
    if new_run:
        await lab.run()
    bridge_ports = await query(lab, BRIDGE_PORTS, device, "ok", at)
    stack_query = None
    if stack is not None:
        stack_query = await query(lab, STACK_TABLE, device, stack_outcome, at)
    fdb = await query(lab, mib_object, device, outcome, at, max(len(rows), 1))
    vlan_query = None
    if vlans is not None and mib_object == QBRIDGE:
        vlan_query = await query(lab, VLAN_TABLE, device, vlan_outcome, at)
    result = await lab.store.store_fdb(
        fdb,
        device,
        rows,
        bridge_port_query=bridge_ports,
        bridge_port_rows=BRIDGE_PORT_ROWS,
        vlan_query=vlan_query,
        vlan_rows=vlans,
        stack_query=stack_query,
        stack_rows=stack,
    )
    return fdb, result


async def by_mac(lab: Lab, n: int) -> list[Any]:
    return [r for r in await lab.rows(fdb_entries) if str(r["mac_address"]) == mac(n)]


async def iface_id(lab: Lab, if_index: int) -> int:
    return (await lab.one(interfaces, if_index=if_index))["id"]


async def presence(lab: Lab, table: Any, specs: tuple, key: tuple[str, ...]) -> dict[tuple, str]:
    async with lab.engine.connect() as conn:
        reader = _Reader(conn, T0 + timedelta(hours=12), timedelta(days=7))
        views = await reader.records(table, specs, key)
    return {
        tuple(view.key.values()): view.groups[specs[0].name].presence.state  # type: ignore[union-attr]
        for view in views
    }


async def fdb_presence(lab: Lab) -> dict[tuple, str]:
    return await presence(lab, fdb_entries, FDB_GROUPS, ("mac_address", "bridge_port"))


def inputs(evidence: dict | None) -> list[tuple[str, Any]]:
    assert evidence is not None
    return [(i.get("mib_object") or i["table"], i["id"]) for i in evidence["inputs"]]


# --- Statuses and validation ------------------------------------------------


async def test_only_learned_entries_are_stored(lab: Lab, engine: AsyncEngine) -> None:
    device = await switch(lab)
    rows = [
        entry(1, status=3),  # learned
        entry(2, status=1),  # other
        entry(3, status=2),  # invalid
        entry(4, status=4),  # self
        entry(5, status=5),  # mgmt
        entry(6, status="self"),
        entry(7, status=9),  # not a status: rejected
        {**entry(8), "mac_address": "01:80:c2:00:00:0e"},  # multicast (the LLDP group): rejected
        {**entry(9), "mac_address": "02:00:00:00:09"},  # five octets: rejected
        {"mac_address": mac(10), "bridge_port": 1, "status": 3},  # Q-BRIDGE without fdb_id
        {**entry(11), "bridge_port": None},  # absent port: rejected
    ]
    fdb, result = await walk(lab, device, rows)

    assert (result.stored, result.rejected, result.skipped) == (1, 5, 5)
    assert result.discarded == {"invalid": 1, "mgmt": 1, "other": 1, "self": 2}
    stored = await lab.rows(fdb_entries)
    assert [str(r["mac_address"]) for r in stored] == [mac(1)]
    assert (await lab.one(snmp_queries, id=fdb))["rejected_count"] == 5
    # No discarded or rejected address is kept anywhere.
    text = await all_rows_text(engine)
    for n in (2, 3, 4, 5, 6, 7, 10, 11):
        assert mac(n) not in text
    assert "01:80:c2:00:00:0e" not in text


def malformed_forms(raw: str) -> set[str]:
    """Every rendering of a malformed address that a log line could carry."""
    octets = raw.split(":")
    digits = "".join(octets)
    forms = {
        raw,
        raw.replace(":", "-"),
        raw.replace(":", "."),
        digits,
        ".".join(digits[i : i + 4] for i in range(0, len(digits), 4)),
        repr(raw),
        repr(raw.encode()),
    }
    if all(len(o) == 2 and all(c in "0123456789abcdef" for c in o) for o in octets):
        decimal = [int(o, 16) for o in octets]
        forms |= {".".join(map(str, decimal)), str(tuple(decimal)), str(decimal)}
        forms.add(bytes(decimal).hex(" "))
        forms.add(repr(bytes(decimal)))
    return forms | {f.upper() for f in forms}


async def test_rejected_forwarding_row_is_counted_and_not_logged(
    lab: Lab,
    engine: AsyncEngine,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Scenario "Rejected forwarding row": counted without the raw value, nothing logged."""
    malformed = [
        "02:00:5e:c4:a7",  # five octets
        "02:00:5e:c4:a7:1b:3d",  # seven octets
        "02:00:5e:c4:zq:1b",  # not hexadecimal
    ]
    device = await switch(lab)
    caplog.set_level(logging.DEBUG)
    rows = [entry(1)] + [{**entry(20 + i), "mac_address": m} for i, m in enumerate(malformed)]
    fdb, result = await walk(lab, device, rows)

    assert (result.stored, result.rejected) == (1, len(malformed))
    assert (await lab.one(snmp_queries, id=fdb))["rejected_count"] == len(malformed)
    stored = await lab.rows(fdb_entries)
    assert [str(r["mac_address"]) for r in stored] == [mac(1)]
    text = await all_rows_text(engine)
    during = list(caplog.records)
    logged = caplog.text + "\n".join(str(r.args) for r in during)
    logged += capsys.readouterr().err
    for raw in malformed:
        forms = malformed_forms(raw)
        assert not {f for f in forms if f in text}, raw
        assert not {f for f in forms if f in logged}, raw
    # Nothing at all is logged while storing the walk, not even without the value.
    assert [(r.name, r.levelname, r.getMessage()) for r in during] == []
    # The capture was live at DEBUG, so the empty list above is not vacuous.
    logging.getLogger("netscanner.store").debug("capture probe")
    assert [r.getMessage() for r in caplog.records] == ["capture probe"]


async def test_rows_cut_by_a_partial_walk_are_counted_not_rejected(lab: Lab) -> None:
    device = await switch(lab)
    rows = [entry(1), {"fdb_id": 3, "mac_address": mac(2), "bridge_port": 1}]
    fdb, result = await walk(lab, device, rows, outcome="partial")
    assert (result.stored, result.rejected, result.skipped, result.discarded) == (1, 0, 1, {})
    assert (await lab.one(snmp_queries, id=fdb))["rejected_count"] == 0
    assert [str(r["mac_address"]) for r in await lab.rows(fdb_entries)] == [mac(1)]


async def test_fdb_rows_need_a_forwarding_table_query(lab: Lab) -> None:
    device = await switch(lab)
    other = await lab.query("IF-MIB::ifTable", device=device)
    bridge_ports = await query(lab, BRIDGE_PORTS, device, "ok", timedelta(0))
    with pytest.raises(StoreError):
        await lab.store.store_fdb(
            other, device, [entry(1)], bridge_port_query=bridge_ports, bridge_port_rows=[]
        )


async def test_companion_queries_must_be_of_the_same_run(lab: Lab) -> None:
    device = await switch(lab)
    old_ports = await query(lab, BRIDGE_PORTS, device, "ok", timedelta(0))
    await lab.run()
    fdb = await query(lab, QBRIDGE, device, "ok", timedelta(hours=1))
    with pytest.raises(StoreError, match="same device and run"):
        await lab.store.store_fdb(
            fdb, device, [entry(1)], bridge_port_query=old_ports, bridge_port_rows=[]
        )


# --- Port translation -------------------------------------------------------


@pytest.mark.parametrize(
    ("bridge_port", "if_index", "linked", "failure"),
    [
        (1, 501, True, None),
        (0, None, False, "bridge_port_zero"),
        (29, None, False, "bridge_port_not_mapped"),  # no row in dot1dBasePortTable
        (28, None, False, "bridge_port_not_mapped"),  # a row without ifIndex
        (27, 999, False, "interface_unknown"),
    ],
)
async def test_port_translation(
    lab: Lab, bridge_port: int, if_index: int | None, linked: bool, failure: str | None
) -> None:
    device = await switch(lab)
    fdb, _ = await walk(lab, device, [entry(1, bridge_port)])
    row = (await by_mac(lab, 1))[0]

    expected_id = await iface_id(lab, if_index) if linked and if_index else None
    assert (row["if_index"], row["interface_id"], row["port_failure"]) == (
        if_index,
        expected_id,
        failure,
    )
    # The bridge port table was read, so the attempt cites its method and
    # sources even when it failed; only a valid translation cites an interface.
    assert (row["port_map_origin"], row["port_map_method"]) == (
        "observed",
        "fdb-bridge-port-ifindex",
    )
    cited = inputs(row["port_map_evidence"])
    assert cited[0] == (QBRIDGE, fdb)
    assert cited[1][0] == BRIDGE_PORTS
    assert (("interfaces", expected_id) in cited) is linked
    assert [c for c in cited if c[0] == "interfaces"] == (
        [("interfaces", expected_id)] if linked else []
    )
    if not linked:
        # Without an interface there is no port and no stack reason (role unknown, D6).
        assert (row["port_if_index"], row["port_interface_id"], row["stack_failure"]) == (
            None,
            None,
            None,
        )


# --- VLAN translation -------------------------------------------------------


@pytest.mark.parametrize(
    ("fdb_id", "vlan_outcome", "vlans", "vlan_id", "failure", "read"),
    [
        (3, "ok", VLAN_ROWS, 10, None, True),
        (6, "ok", VLAN_ROWS, None, "fdb_id_not_mapped", True),
        (5, "ok", VLAN_ROWS, None, "fdb_id_shared", True),
        (3, "not_available", [], None, "vlan_table_unavailable", False),
        (3, "no_response", [], None, "vlan_table_unavailable", False),
        (3, "ok", None, None, "vlan_table_unavailable", False),  # not read
        # A partial table could hide another VLAN of the same database.
        (3, "partial", VLAN_ROWS, None, "vlan_table_unavailable", True),
        (6, "partial", VLAN_ROWS, None, "vlan_table_unavailable", True),
        (5, "partial", VLAN_ROWS, None, "fdb_id_shared", True),
        # A VLAN whose database is not known has the same effect.
        (3, "ok", [*VLAN_ROWS, {"vlan_id": 40}], None, "vlan_table_unavailable", True),
        # The same association under another time mark (a TimeFilter) is one.
        (3, "ok", [*VLAN_ROWS, {"vlan_id": 10, "fdb_id": 3}], 10, None, True),
        # The same VLAN with another filtering database contradicts the table.
        (3, "ok", [*VLAN_ROWS, {"vlan_id": 20, "fdb_id": 6}], None, "vlan_table_unavailable", True),
        (6, "ok", [*VLAN_ROWS, {"vlan_id": 20, "fdb_id": 6}], None, "vlan_table_unavailable", True),
    ],
)
async def test_vlan_translation(
    lab: Lab,
    fdb_id: int,
    vlan_outcome: str,
    vlans: list[dict] | None,
    vlan_id: int | None,
    failure: str | None,
    read: bool,
) -> None:
    device = await switch(lab)
    fdb, _ = await walk(
        lab, device, [entry(1, fdb_id=fdb_id)], vlans=vlans, vlan_outcome=vlan_outcome
    )
    row = (await by_mac(lab, 1))[0]
    assert (row["fdb_id"], row["vlan_id"], row["vlan_failure"]) == (fdb_id, vlan_id, failure)
    # Method and sources whenever the VLAN table was read, a failure included.
    if not read:
        assert (row["vlan_map_method"], row["vlan_map_evidence"]) == (None, None)
    else:
        assert row["vlan_map_method"] == "fdb-id-vlan"
        cited = inputs(row["vlan_map_evidence"])
        assert cited[0] == (QBRIDGE, fdb) and cited[1][0] == VLAN_TABLE


async def test_invalid_companion_rows_counted_per_table(lab: Lab, engine: AsyncEngine) -> None:
    device = await switch(lab)
    bridge_ports = await query(lab, BRIDGE_PORTS, device, "ok", timedelta(0), rows=9)
    vlan_query = await query(lab, VLAN_TABLE, device, "ok", timedelta(0), rows=6)
    fdb = await query(lab, QBRIDGE, device, "ok", timedelta(0))
    result = await lab.store.store_fdb(
        fdb,
        device,
        [entry(1)],
        bridge_port_query=bridge_ports,
        bridge_port_rows=[
            *BRIDGE_PORT_ROWS,
            {"bridge_port": 0, "if_index": 501},  # bridge port 0 is not a port
            {"bridge_port": 30, "if_index": -1},
        ],
        vlan_query=vlan_query,
        vlan_rows=[*VLAN_ROWS, {"vlan_id": 4095, "fdb_id": 3}, {"vlan_id": 50, "fdb_id": -2}],
        stack_query=None,
    )

    assert result.aux_rejected == {BRIDGE_PORTS: 2, VLAN_TABLE: 2}
    assert (result.stored, result.rejected) == (1, 0)
    # The companion queries keep their recorded counts, and nothing of the
    # rejected rows is stored.
    for query_id, rows in ((bridge_ports, 9), (vlan_query, 6)):
        recorded = await lab.one(snmp_queries, id=query_id)
        assert (recorded["row_count"], recorded["rejected_count"]) == (rows, 0)
    # Rows were rejected, so the VLAN table is not trusted for a verdict.
    assert (await by_mac(lab, 1))[0]["vlan_failure"] == "vlan_table_unavailable"


async def test_bridge_mib_entries_have_no_vlan(lab: Lab) -> None:
    device = await switch(lab)
    await walk(lab, device, [entry(1, fdb_id=None)], mib_object=BRIDGE)
    row = (await by_mac(lab, 1))[0]
    assert (row["fdb_id"], row["vlan_id"], row["vlan_failure"]) == (None, None, "bridge_mib")
    assert row["if_index"] == 501


# --- Stack translation (design D16) -----------------------------------------


@pytest.mark.parametrize(
    ("bridge_port", "stack", "stack_outcome", "port", "failure", "steps"),
    [
        pytest.param(24, STACK_ROWS, "ok", 524, None, (550, 524), id="unit-over-port"),
        pytest.param(25, STACK_ROWS, "ok", 560, None, (560,), id="unit-over-aggregate"),
        pytest.param(
            26, STACK_ROWS, "ok", 570, "stack_branch_ambiguous", (570,), id="ambiguous-branch"
        ),
        pytest.param(1, STACK_ROWS, "ok", 501, None, (501,), id="not-in-service-ignored"),
        pytest.param(22, STACK_ROWS, "ok", 522, None, (522,), id="port-without-stack-rows"),
        pytest.param(24, [], "empty", 550, None, (550,), id="empty-stack-table"),
        pytest.param(
            24, [], "not_available", 550, "stack_table_unavailable", None, id="not-available"
        ),
        pytest.param(24, [], "no_response", 550, "stack_table_unavailable", None, id="no-response"),
        pytest.param(24, None, None, 550, "stack_table_unavailable", None, id="not-read"),
        pytest.param(
            24,
            _stack((0, 550, 1), (0, 560, 1), (524, 0, 1)),
            "partial",
            550,
            "stack_incomplete",
            (550,),
            id="partial",
        ),
        pytest.param(
            24,
            _stack((550, 999, 1)),
            "ok",
            550,
            "lower_layer_unknown",
            (550,),
            id="lower-layer-unknown",
        ),
        pytest.param(
            24, _stack((524, 550, 1), (550, 524, 1)), "ok", 550, "stack_loop", (550,), id="loop"
        ),
        pytest.param(
            24,
            [*STACK_ROWS, {"higher_layer": 550, "lower_layer": -1, "status": 1}],
            "ok",
            550,
            "stack_incomplete",
            (550,),
            id="rejected-stack-row",
        ),
    ],
)
async def test_stack_translation(
    lab: Lab,
    bridge_port: int,
    stack: list[dict] | None,
    stack_outcome: str | None,
    port: int,
    failure: str | None,
    steps: tuple[int, ...] | None,
) -> None:
    device = await switch(lab)
    await walk(lab, device, [entry(1, bridge_port)], stack=stack, stack_outcome=stack_outcome or "")
    row = (await by_mac(lab, 1))[0]

    assert (row["port_if_index"], row["port_interface_id"], row["stack_failure"]) == (
        port,
        await iface_id(lab, port),
        failure,
    )
    assert row["stack_map_origin"] == "observed"
    if steps is None:
        assert row["stack_map_method"] is None
    else:
        assert row["stack_map_method"] == "fdb-ifstack-lower-layer"
        cited = inputs(row["stack_map_evidence"])
        assert cited[0][0] == STACK_TABLE
        assert cited[1:] == [("interfaces", await iface_id(lab, i)) for i in steps]


# --- Presence and history ---------------------------------------------------


async def test_repeated_walk_keeps_one_row(lab: Lab) -> None:
    device = await switch(lab)
    first, _ = await walk(lab, device, [entry(1)])
    second, _ = await walk(lab, device, [entry(1)], new_run=True, at=timedelta(hours=1))

    (row,) = await lab.rows(fdb_entries)
    assert (row["entry_first_query_id"], row["entry_last_query_id"]) == (first, second)
    assert row["entry_last_complete_query_id"] == second
    assert await fdb_presence(lab) == {(mac(1), 1): "present"}


async def test_moved_mac_gets_a_new_row(lab: Lab) -> None:
    device = await switch(lab)
    first, _ = await walk(lab, device, [entry(1, bridge_port=1)])
    second, _ = await walk(
        lab, device, [entry(1, bridge_port=22)], new_run=True, at=timedelta(hours=1)
    )

    old, new = await by_mac(lab, 1)
    assert (old["bridge_port"], old["entry_last_query_id"]) == (1, first)
    assert (new["bridge_port"], new["entry_first_query_id"], new["if_index"]) == (22, second, 522)
    assert await fdb_presence(lab) == {(mac(1), 1): "absent", (mac(1), 22): "present"}


async def test_entry_gone_from_a_complete_walk(lab: Lab) -> None:
    device = await switch(lab)
    await walk(lab, device, [entry(1), entry(2)])
    await walk(lab, device, [entry(1)], new_run=True, at=timedelta(hours=1))
    assert await fdb_presence(lab) == {(mac(1), 1): "present", (mac(2), 1): "absent"}

    # A later partial walk confirms no absence: presence stays as it was.
    await walk(lab, device, [], new_run=True, at=timedelta(hours=2), outcome="partial")
    assert await fdb_presence(lab) == {(mac(1), 1): "present", (mac(2), 1): "absent"}


# --- Aggregate members ------------------------------------------------------


async def members(lab: Lab, device: int, rows: list[dict], outcome: str, at: timedelta) -> int:
    stack = await query(lab, STACK_TABLE, device, outcome, at)
    await lab.store.store_aggregate_members(stack, device, rows)
    return stack


async def member_presence(lab: Lab) -> dict[tuple, str]:
    return await presence(lab, aggregate_members, (AGGREGATE_MEMBER_GROUP,), ("member_if_index",))


async def test_members_stored_from_active_aggregate_rows(lab: Lab) -> None:
    device = await switch(lab)
    rows = [
        *STACK_ROWS,
        {"higher_layer": 560, "lower_layer": 527, "status": 2},  # notInService
        {"higher_layer": 560, "lower_layer": 528, "status": 3},  # notReady
        {"higher_layer": 560, "lower_layer": 0, "status": 1},  # lower layer 0
        {"higher_layer": 560, "lower_layer": 998, "status": 1},  # member not an interface
    ]
    stack = await query(lab, STACK_TABLE, device, "ok", timedelta(0))
    result = await lab.store.store_aggregate_members(stack, device, rows)

    stored = await lab.rows(aggregate_members)
    aggregate = await iface_id(lab, 560)
    assert [(r["aggregate_interface_id"], r["member_if_index"]) for r in stored] == [
        (aggregate, 525),
        (aggregate, 526),
        (aggregate, 998),
    ]
    assert [r["member_interface_id"] for r in stored] == [
        await iface_id(lab, 525),
        await iface_id(lab, 526),
        None,
    ]
    assert all(
        (r["origin"], r["method"], r["last_query_id"]) == ("observed", None, stack) for r in stored
    )
    assert (result.stored, result.rejected, result.skipped) == (3, 0, len(rows) - 3)


async def test_member_gone_after_a_complete_walk(lab: Lab) -> None:
    device = await switch(lab)
    both = _stack((560, 525, 1), (560, 526, 1))
    await members(lab, device, both, "ok", timedelta(0))
    assert await member_presence(lab) == {(525,): "present", (526,): "present"}

    await lab.run()
    await members(lab, device, _stack((560, 525, 1), (560, 526, 2)), "ok", timedelta(hours=1))
    assert await member_presence(lab) == {(525,): "present", (526,): "absent"}


async def test_members_kept_after_a_partial_walk(lab: Lab) -> None:
    device = await switch(lab)
    await members(lab, device, _stack((560, 525, 1), (560, 526, 1)), "ok", timedelta(0))

    await lab.run()
    await members(lab, device, _stack((0, 560, 1)), "partial", timedelta(hours=1))
    assert await member_presence(lab) == {(525,): "present", (526,): "present"}


# --- Forwarding-table attempts (design D17) ----------------------------------


async def test_attempt_replaces_only_a_weaker_one(lab: Lab) -> None:
    device = await switch(lab)
    run = lab._run
    assert run is not None
    fdb = await query(lab, QBRIDGE, device, "ok", timedelta(0))
    await lab.store.record_fdb_attempt(run, device, "skipped", detail="max_devices")
    await lab.store.record_fdb_attempt(run, device, "complete", query_id=fdb)
    await lab.store.record_fdb_attempt(run, device, "no_response")
    rows = await lab.rows(fdb_attempts)
    assert [(r["status"], r["query_id"], r["detail"]) for r in rows] == [("complete", fdb, None)]
    with pytest.raises(StoreError):
        await lab.store.record_fdb_attempt(run, device, "unknown")


async def test_device_for_a_stored_address(lab: Lab) -> None:
    device = await switch(lab)
    assert await lab.store.device_for_address("10.99.0.11") == device
    assert await lab.store.device_for_address("10.99.0.99") is None

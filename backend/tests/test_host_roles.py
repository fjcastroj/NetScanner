# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Port roles (add-host-location D6, D16): the pure function, without a database."""

from __future__ import annotations

import json

import pytest

from netscanner.hosts.roles import (
    IF_TYPE_LAG,
    MacFact,
    Member,
    NeighbourFact,
    Port,
    ReportFact,
    Signals,
    network_capabilities,
    port_role,
)
from netscanner.store.evidence import MAX_EVIDENCE_BYTES

PORT, AGG, M1, M2, LOGICAL = 10, 60, 25, 26, 55


def neighbour(
    interface: int = PORT,
    *,
    managed: int | None = None,
    capabilities: tuple[str, ...] | None = ("stationOnly",),
    entry: int = 1,
    protocol: str = "lldp",
) -> NeighbourFact:
    return NeighbourFact(
        entry_id=entry,
        protocol=protocol,
        interface_id=interface,
        managed_device_id=managed,
        managed_device_name="sw-b" if managed else None,
        capabilities=capabilities,
    )


def signals(*facts: object) -> Signals:
    neighbours: dict = {}
    reports: dict = {}
    macs: dict = {}
    for f in facts:
        target = (
            neighbours
            if isinstance(f, NeighbourFact)
            else reports
            if isinstance(f, ReportFact)
            else macs
        )
        target.setdefault(f.interface_id, []).append(f)  # type: ignore[attr-defined]
    return Signals(neighbours, reports, macs)


def aggregate(*, complete: bool = True, members: tuple[int, ...] = (M1, M2)) -> Port:
    return Port(
        AGG,
        "ae0",
        IF_TYPE_LAG,
        tuple(Member(m, 100 + m, f"ge-0/0/{m}") for m in members),
        stack_complete=complete,
    )


# --- Each signal --------------------------------------------------------------------


def test_managed_neighbour() -> None:
    role = port_role(Port(PORT), signals(neighbour(managed=7)))
    assert role.role == "infrastructure"
    assert [(s.signal, s.detail["device_id"]) for s in role.signals] == [("neighbour_managed", 7)]


@pytest.mark.parametrize(
    "capabilities",
    [("router",), ("bridge",), ("wlanAccessPoint",), ("repeater",), ("switch",)],
)
def test_network_capability(capabilities: tuple[str, ...]) -> None:
    role = port_role(Port(PORT), signals(neighbour(capabilities=capabilities)))
    assert role.role == "infrastructure"
    assert [s.signal for s in role.signals] == ["neighbour_capability"]


def test_reported_by_a_managed_device() -> None:
    report = ReportFact(entry_id=9, reporter_device_id=3, reporter_name="sw-c", interface_id=PORT)
    role = port_role(Port(PORT), signals(report))
    assert role.role == "infrastructure"
    [signal] = role.signals
    assert (signal.signal, signal.table, signal.record_id) == (
        "reported_by_managed",
        "neighbor_entries",
        9,
    )


def test_managed_mac_address() -> None:
    role = port_role(
        Port(PORT), signals(MacFact(fdb_entry_id=4, interface_id=PORT, managed_device_id=2))
    )
    assert role.role == "infrastructure"
    [signal] = role.signals
    assert (signal.signal, signal.table, signal.record_id) == ("managed_mac", "fdb_entries", 4)


def test_phone_with_a_pc_port_is_access() -> None:
    role = port_role(Port(PORT), signals(neighbour(capabilities=("bridge", "telephone"))))
    assert (role.role, role.signals) == ("access", ())


def test_phone_that_also_routes_counts_the_router() -> None:
    assert network_capabilities(["bridge", "telephone", "router"]) == ["router"]


def test_access_point() -> None:
    role = port_role(Port(PORT), signals(neighbour(capabilities=("bridge", "wlanAccessPoint"))))
    assert role.role == "infrastructure"
    assert role.signals[0].detail["capabilities"] == ["bridge", "wlanAccessPoint"]


def test_port_without_interface_is_unknown() -> None:
    role = port_role(Port(None), signals(neighbour()))
    assert (role.role, role.reason) == ("unknown", "no_interface")


def test_no_signal_is_access() -> None:
    role = port_role(Port(PORT), signals(neighbour(PORT + 1, managed=7)))  # another port's
    assert (role.role, role.signals, role.reason) == ("access", (), None)


def test_unknown_capabilities_are_no_signal() -> None:
    role = port_role(Port(PORT), signals(neighbour(capabilities=None)))
    assert role.role == "access"


def test_logical_unit_uses_the_physical_port() -> None:
    # The neighbour is on the physical port; the inventory passes the port
    # reached through ifStackTable, never the logical unit.
    facts = signals(neighbour(PORT, managed=7))
    assert port_role(Port(PORT), facts).role == "infrastructure"
    assert port_role(Port(LOGICAL), facts).role == "access"


# --- Aggregates (D6, D16) -----------------------------------------------------------------


def test_managed_lldp_neighbour_on_a_member() -> None:
    role = port_role(aggregate(), signals(neighbour(M1, managed=7, capabilities=("bridge",))))
    assert role.role == "infrastructure"
    assert {(s.signal, s.member, s.table) for s in role.signals} == {
        ("neighbour_managed", "ge-0/0/25", "neighbor_entries"),
        ("neighbour_capability", "ge-0/0/25", "neighbor_entries"),
    }
    evidence = role.evidence(("interfaces", AGG), {"port": "ae0"})
    tables = [i["table"] for i in evidence["inputs"]]
    assert tables == [
        "interfaces",
        "neighbor_entries",
        "neighbor_entries",
        "aggregate_members",
        "aggregate_members",
    ]
    assert evidence["inputs"][1]["snapshot"]["member"] == "ge-0/0/25"


def test_same_aggregate_without_the_member_signal_is_access() -> None:
    role = port_role(aggregate(), signals())
    assert (role.role, role.reason) == ("access", None)


@pytest.mark.parametrize("complete", [False], ids=["partial-or-unanswered"])
def test_incomplete_stack_walk_without_signal(complete: bool) -> None:
    role = port_role(aggregate(complete=complete), signals())
    assert (role.role, role.reason) == ("unknown", "aggregate_members_unknown")


def test_no_present_member_without_signal() -> None:
    role = port_role(aggregate(members=()), signals())
    assert (role.role, role.reason) == ("unknown", "aggregate_members_unknown")


def test_signal_on_the_aggregate_itself() -> None:
    role = port_role(aggregate(complete=False), signals(neighbour(AGG, capabilities=("router",))))
    assert role.role == "infrastructure" and role.signals[0].member is None


# --- Evidence ----------------------------------------------------------------------------


def test_evidence_is_inferred_with_a_snapshot() -> None:
    role = port_role(Port(PORT), signals())
    evidence = role.evidence(("interfaces", PORT), {"port": "ge-0/0/1"})
    assert evidence["method"] == "host-port-role"
    [anchor] = evidence["inputs"]
    assert anchor["snapshot"]["role"] == "access" and anchor["snapshot"]["signals"] == []


def size(evidence: dict) -> int:
    return len(json.dumps(evidence, separators=(",", ":")).encode())


def test_evidence_of_many_signals_is_bounded_and_keeps_each_kind() -> None:
    many = [
        neighbour(managed=7, capabilities=("bridge",), entry=i) for i in range(1, 61)
    ]  # 120 signals
    report = ReportFact(entry_id=900, reporter_device_id=3, reporter_name="sw-c", interface_id=PORT)
    mac = MacFact(fdb_entry_id=901, interface_id=PORT, managed_device_id=2)
    role = port_role(Port(PORT), signals(*many, report, mac))
    # The role counts every signal, whatever the evidence lists.
    assert role.role == "infrastructure" and len(role.signals) == 122
    evidence = role.evidence(("interfaces", PORT), {"port": "ge-0/0/1"})
    inputs = evidence["inputs"]
    assert inputs[0]["table"] == "interfaces" and inputs[0]["snapshot"]["signal_count"] == 122
    # The first signal of each kind is listed right after the port.
    assert [i["snapshot"]["signal"] for i in inputs[1:5]] == [
        "neighbour_managed",
        "neighbour_capability",
        "reported_by_managed",
        "managed_mac",
    ]
    assert evidence["truncated"] is True
    assert sum(evidence["omitted"].values()) == 1 + 122 - len(inputs)
    assert evidence["omitted"]["port"] == evidence["omitted"]["decisive_signals"] == 0
    assert len(inputs) <= 64 and size(evidence) <= MAX_EVIDENCE_BYTES


def test_evidence_order_is_deterministic() -> None:
    facts = [neighbour(managed=7, entry=i) for i in range(1, 70)]
    a = port_role(Port(PORT), signals(*facts)).evidence(("interfaces", PORT), {"port": "p"})
    b = port_role(Port(PORT), signals(*reversed(facts))).evidence(
        ("interfaces", PORT), {"port": "p"}
    )
    assert a == b


def test_evidence_not_truncated() -> None:
    role = port_role(Port(PORT), signals(neighbour(managed=7)))
    evidence = role.evidence(("interfaces", PORT), {"port": "ge-0/0/1"})
    assert evidence["truncated"] is False and set(evidence["omitted"].values()) == {0}

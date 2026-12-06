# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""End-host inventory on stored data (add-host-location D5-D8, D14, D16, D17).

The lab cases of design D14 after a lab discovery, and runs against scripted
agents for the cases the lab does not hold. Addresses are taken from what the
run stored, never written here.
"""

from __future__ import annotations

from typing import Any

import pytest
from pysnmp.proto import rfc1902
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.hosts import Host, hosts, port_roles
from netscanner.store.service import Store

from .discovery_run import Network, discover
from .test_discovery_lab import SILENT, SRX, SW1, SW2, Lab, lab  # noqa: F401
from .test_fdb_discovery import (  # noqa: F401
    bridge_fdb,
    qbridge_fdb,
    run_on,
    secret_key,
    silent,
    switch,
)

ARP = "IP-MIB::ipNetToPhysicalTable"


async def rows(engine: AsyncEngine, sql: str, **params: object) -> list[dict]:
    async with engine.connect() as conn:
        return [dict(r) for r in (await conn.execute(text(sql), params)).mappings()]


def candidates(host: Host) -> list[tuple[str | None, str | None]]:
    return [(c.device_name, c.port_name) for c in host.location.candidates]


def with_reason(found: list[Host], reason: str) -> list[Host]:
    return [h for h in found if h.location.reason == reason]


def signals(sighting: Any) -> set[tuple[str, str | None]]:
    return {(s.signal, s.member) for s in sighting.role.signals}


async def device_id(engine: AsyncEngine, name: str) -> int:
    [found] = await rows(engine, "SELECT id FROM devices WHERE sys_name = :n", n=name)
    return found["id"]


# --- The lab cases (D14) ---------------------------------------------------------------


@pytest.mark.db
@pytest.mark.lab
async def test_locations_of_the_lab(lab: Lab) -> None:  # noqa: F811
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert run.status == "completed"
    store = Store(lab.engine)
    found = await hosts(store)
    located = [h for h in found if h.location.kind != "not_located"]
    # Every sighting is confirmed and no device is a coverage warning:
    # lab-sw-03's attempt is complete (empty tables, design D1).
    assert all(s.confirmed for h in found for s in h.sightings)
    assert all(h.location.unconfirmed_devices == () for h in found)

    # Host on one access port.
    on_port = [h for h in located if candidates(h) == [("lab-sw-01", "ge-0/0/1")]]
    assert on_port and all(
        (h.location.kind, h.location.reason, h.location.method)
        == ("direct", "single_access_port", "host-location-access-port")
        for h in on_port
    )
    snapshot = on_port[0].location.evidence["inputs"][0]["snapshot"]
    assert (snapshot["device"], snapshot["port"], snapshot["role"]) == (
        "lab-sw-01",
        "ge-0/0/1",
        "access",
    )
    assert snapshot["vlan_id"] in (10, 20) and on_port[0].location.flags == ()

    # Host on two access ports.
    [two] = with_reason(found, "multiple_access_ports")
    assert [(c.port_name, c.vlans) for c in two.location.candidates] == [
        ("ge-0/0/0", (20,)),
        ("ge-0/0/21", (10,)),
    ]

    # Hosts only on the uplink, through the logical unit ge-0/0/23.0.
    uplink = [h for h in with_reason(found, "only_infrastructure_ports")
              if candidates(h) == [("lab-sw-01", "ge-0/0/23")]]  # fmt: skip
    assert len(uplink) == 2
    for h in uplink:
        [s] = h.sightings
        assert (s.bridge_port, s.bridge_interface_name, s.port_name, s.stack_failure) == (
            24,
            "ge-0/0/23.0",
            "ge-0/0/23",
            None,
        )
        assert {name for name, _ in signals(s)} == {
            "neighbour_managed",
            "neighbour_capability",
            "managed_mac",
        }
        assert "stack_unverified" not in h.location.flags
        snapshot = h.location.evidence["inputs"][0]["snapshot"]
        assert (snapshot["bridge_interface"], snapshot["port"]) == ("ge-0/0/23.0", "ge-0/0/23")

    # Behind the access point.
    [behind_ap] = [h for h in found if candidates(h) == [("lab-sw-01", "ge-0/0/19")]]
    assert behind_ap.location.reason == "only_infrastructure_ports"
    assert signals(behind_ap.sightings[0]) == {("neighbour_capability", None)}

    # Hosts behind the aggregate: direct on lab-sw-02, ae0 infrastructure by its member.
    behind_ae0 = [h for h in located if h.location.candidates[0].device_name == "lab-sw-02"]
    assert len(behind_ae0) == 5
    for h in behind_ae0:
        assert (h.location.kind, h.location.flags) == ("direct", ())  # ifStackTable empty
        [ae0] = [s for s in h.sightings if s.device_name == "lab-sw-01"]
        assert (ae0.port_name, ae0.role.role, ae0.stack_failure) == ("ae0", "infrastructure", None)
        assert signals(ae0) == {
            ("neighbour_managed", "ge-0/0/24"),
            ("neighbour_capability", "ge-0/0/24"),
        }  # no managed_mac: lab-sw-02's MAC address is not learned on ae0
        assert [m.name for m in ae0.role.members] == ["ge-0/0/24", "ge-0/0/25"]
        roles = {i["snapshot"]["role"] for i in h.location.evidence["inputs"]}
        assert roles == {"access", "infrastructure"}

    # IP addresses from srx-01's ARP table, and the search by one of them.
    srx = (await run.by_address())[SRX]["device_id"]
    on_sw1 = [h for h in located if h.location.candidates[0].device_name == "lab-sw-01"]
    assert on_sw1 and all(
        any((a.source.device_id, a.source.mib_object) == (srx, ARP) for a in h.addresses)
        for h in on_sw1
    )
    host = on_port[0]
    [address] = [a for a in host.addresses if a.source.mib_object == ARP]
    assert address.source.origin == "observed" and address.source.present
    [searched] = await hosts(store, ip_address=address.address)
    assert (searched.mac, candidates(searched)) == (host.mac, [("lab-sw-01", "ge-0/0/1")])
    assert all(v.source.method == "fdb-id-vlan" for v in host.vlans)

    # Known only from an ARP table.
    assert any(h.location.reason == "no_current_sighting" and h.addresses for h in found)

    # MAC addresses of managed devices are not hosts.
    managed = await rows(
        lab.engine,
        "SELECT phys_address::text AS mac FROM interfaces WHERE phys_address IS NOT NULL",
    )
    assert managed and not {m["mac"] for m in managed} & {h.mac for h in found}

    # lab-sw-02 port 1 faces lab-sw-01: infrastructure.
    sw2 = await device_id(lab.engine, "lab-sw-02")
    [port1] = await rows(
        lab.engine, "SELECT id FROM interfaces WHERE device_id = :d AND if_index = 1", d=sw2
    )
    role = (await port_roles(store, sw2))[port1["id"]]
    assert role.role == "infrastructure"
    # lab-sw-02 has no LLDP-MIB: managed_mac cites the entry of lab-sw-01's MAC
    # address, and lab-sw-01's own LLDP entry also names this port.
    assert {(s.signal, s.table) for s in role.signals} == {
        ("managed_mac", "fdb_entries"),
        ("reported_by_managed", "neighbor_entries"),
    }


@pytest.mark.db
@pytest.mark.lab
async def test_second_run_where_lab_sw_02_does_not_answer(lab: Lab) -> None:  # noqa: F811
    first = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert first.status == "completed"
    ports = {a: p for a, p in lab.network.ports.items() if a != SW2}
    network = Network(ports, default=lab.silent.port)
    second = await discover(
        lab.engine,
        lab.secret_key,
        network,
        credential={"version": "2c", "community": "netscanner-lab"},
        seeds=[SRX, SW1, SW2, SILENT],
        max_depth=1,
    )
    assert second.status == "completed"
    sw2 = await device_id(lab.engine, "lab-sw-02")
    [attempt] = await rows(
        lab.engine,
        "SELECT status FROM fdb_attempts WHERE run_id = :r AND device_id = :d",
        r=second.run_id,
        d=sw2,
    )
    assert attempt["status"] == "no_response"

    found = await hosts(Store(lab.engine))
    behind = [
        h for h in found if any(c.device_id == sw2 for c in h.location.unconfirmed_candidates)
    ]
    assert len(behind) == 5
    for h in behind:
        # Confirmed only on ae0 (infrastructure): the location is already probable,
        # keeps its reason and lists lab-sw-02's access port apart (design D17).
        assert (h.location.kind, h.location.reason) == ("probable", "only_infrastructure_ports")
        [apart] = h.location.unconfirmed_candidates
        assert (apart.role, apart.reason, apart.unconfirmed) == ("access", "no_response", True)
        assert h.location.unconfirmed_devices == (sw2,)
        assert "unconfirmed_devices" in h.location.flags
    # The coverage warning is on every location, whether or not lab-sw-02 saw the host.
    direct = [h for h in found if h.location.kind == "direct"]
    assert direct and all(h.location.unconfirmed_devices == (sw2,) for h in direct)


@pytest.mark.db
@pytest.mark.lab
async def test_run_that_does_not_attempt_lab_sw_02_mixes_runs(lab: Lab) -> None:  # noqa: F811
    await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    second = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1, exclusions=[f"{SW2}/32"])
    assert (await second.by_address())[SW2]["skip_reason"] == "excluded"
    found = await hosts(Store(lab.engine))
    behind = [h for h in found if h.location.candidates
              and h.location.candidates[0].device_name == "lab-sw-02"]  # fmt: skip
    assert len(behind) == 5
    for h in behind:
        # lab-sw-02's latest attempt is still the first run's complete one.
        assert (h.location.kind, h.location.flags) == ("direct", ("mixed_runs",))
        assert len({s.confirmed_run_id for s in h.sightings}) == 2


# --- Scripted agents -------------------------------------------------------------------------


@pytest.mark.db
async def test_mac_address_that_moves_to_another_port(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
) -> None:
    await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(1, port=1)))
    await run_on(engine, secret_key, silent, switch(fdb=qbridge_fdb(1, port=2)))
    [host] = await hosts(Store(engine))
    assert (host.location.kind, candidates(host)) == ("direct", [("sw-a", "port2")])
    history = sorted((h.bridge_port, h.present) for h in host.history)
    assert history == [(1, False), (2, True)]
    assert all(h.first_seen_at <= h.last_seen_at for h in host.history)


@pytest.mark.db
async def test_entries_after_an_exception_are_unconfirmed_not_absent(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The second run walks dot1qTpFdbTable completely and then fails: that walk
    # is not an attempt's query, so the entries stay present, as sightings of the
    # first run's complete attempt, unconfirmed by the error (D17).
    from netscanner.discovery import mapping

    await run_on(engine, secret_key, silent, switch())

    def failing(result: object) -> list[dict]:
        raise LookupError("unexpected row")

    monkeypatch.setattr(mapping, "dot1q_fdb_rows", failing)
    await run_on(engine, secret_key, silent, switch())
    found = await hosts(Store(engine))
    assert len(found) == 2
    for host in found:
        assert (host.location.kind, host.location.reason) == (
            "not_located",
            "no_confirmed_sighting",
        )
        [s] = host.location.unconfirmed
        assert (s.attempt_status, s.attempt_detail) == ("error", "exception")


@pytest.mark.db
@pytest.mark.parametrize("first", ["q_bridge", "bridge_mib"])
async def test_forwarding_table_that_changes_between_runs(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    first: str,
) -> None:
    # Q-BRIDGE-MIB entries are on bridge port 1, BRIDGE-MIB ones on bridge port 2.
    tables = {"q_bridge": qbridge_fdb(2, port=1), "bridge_mib": bridge_fdb(2, port=2)}
    second = "bridge_mib" if first == "q_bridge" else "q_bridge"
    await run_on(engine, secret_key, silent, switch(fdb=tables[first]))
    await run_on(engine, secret_key, silent, switch(fdb=tables[second]))
    found = await hosts(Store(engine))
    assert len(found) == 2
    port = "port2" if second == "bridge_mib" else "port1"
    for host in found:
        # Only the entries the latest complete attempt confirmed are sightings.
        assert {(s.port_name, s.confirmed) for s in host.sightings} == {(port, True)}
        assert (host.location.kind, candidates(host)) == ("direct", [("sw-a", port)])
        history = {(h.bridge_port, h.present) for h in host.history}
        old_port = 1 if first == "q_bridge" else 2
        assert history == {(old_port, False), (3 - old_port, True)}


IF_TYPE_OID = (1, 3, 6, 1, 2, 1, 2, 2, 1, 3)


@pytest.mark.db
@pytest.mark.parametrize(
    ("port", "lag", "kind", "reason", "role"),
    [
        pytest.param(1, False, "direct", "single_access_port", ("access", None), id="port"),
        pytest.param(
            3,
            True,
            "probable",
            "port_unknown",
            ("unknown", "aggregate_members_unknown"),
            id="aggregate",
        ),
    ],
)
async def test_interface_stack_table_not_available(
    engine: AsyncEngine,
    secret_key: str,  # noqa: F811
    silent: Any,  # noqa: F811
    port: int,
    lag: bool,
    kind: str,
    reason: str,
    role: tuple[str, str | None],
) -> None:
    # Unlike the lab (snmpsim answers noSuchInstance), this agent answers
    # noSuchObject: ifStackTable is not_available and nothing confirms the port.
    extra = {(*IF_TYPE_OID, 3): rfc1902.Integer32(161)} if lag else {}
    data = switch(layers={}, fdb=qbridge_fdb(1, port=port), extra=extra)
    run = await run_on(engine, secret_key, silent, data)
    [stack] = [q for q in await run.queries() if q["mib_object"] == "IF-MIB::ifStackTable"]
    assert stack["outcome"] == "not_available"
    [host] = await hosts(Store(engine))
    [s] = host.sightings
    assert (s.port_name, s.stack_failure) == (f"port{port}", "stack_table_unavailable")
    assert (s.role.role, s.role.reason) == role
    assert (host.location.kind, host.location.reason) == (kind, reason)
    assert host.location.flags == ("stack_unverified",)


@pytest.mark.db
async def test_no_data_gives_an_empty_inventory(engine: AsyncEngine) -> None:
    assert await hosts(Store(engine)) == []
    assert await hosts(Store(engine), ip_address="10.99.0.250") == []

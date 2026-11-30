# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Topology rules on stored fixtures (topology-view spec, add-topology-view D2-D6).

The fixtures go through the store and the neighbour view, so the topology is
built from the same views as in production. The lab cases are in
``test_discovery_lab.py``.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.store.identity import Chassis
from netscanner.store.service import Store
from netscanner.topology import Link, Topology, read_topology

from .conftest import Clock, all_rows_text
from .store_lab import Lab

pytestmark = pytest.mark.db

MAC = 4  # LLDP chassis id subtype macAddress
IF_NAME = 5  # LLDP port id subtype interfaceName


@pytest.fixture
def lab(store: Store, engine: AsyncEngine) -> Lab:
    return Lab(store, engine)


async def switch(lab: Lab, address: str, name: str, chassis: str, ports: int = 3) -> int:
    """A managed device with a chassis id and interfaces ``<name>-p1``.. (ifIndex = port)."""
    device = await lab.device(address, name=name, chassis=Chassis(MAC, chassis))
    base = await lab.query("IF-MIB::ifTable", device=device, address=address)
    await lab.store.store_if_table(base, device, [{"if_index": i} for i in range(1, ports + 1)])
    ext = await lab.query("IF-MIB::ifXTable", device=device, address=address)
    await lab.store.store_if_xtable(
        ext, device, [{"if_index": i, "if_name": f"{name}-p{i}"} for i in range(1, ports + 1)]
    )
    return device


def neighbour(port: int, index: int, **fields: Any) -> dict[str, Any]:
    return {"local_port_num": port, "remote_index": index, **fields}


async def lldp(
    lab: Lab,
    device: int,
    address: str,
    name: str,
    entries: list[dict[str, Any]],
    addresses: dict[tuple[int, int], str] | None = None,
    *,
    mapped: bool = True,
    **query: Any,
) -> None:
    """Store LLDP entries, their addresses (a confirmed absence otherwise), and the
    local port table with port ids ``<name>-p<n>`` (mapped by ifName)."""
    rem = await lab.query(
        "LLDP-MIB::lldpRemTable", device=device, address=address, rows=len(entries), **query
    )
    await lab.store.store_neighbors(rem, device, entries)
    rows = [
        {"local_port_num": p, "remote_index": i, "address": a}
        for (p, i), a in (addresses or {}).items()
    ]
    man_query = dict(query)
    if not rows:
        man_query.update(outcome="empty", indicator="end_of_subtree")
    man = await lab.query(
        "LLDP-MIB::lldpRemManAddrTable", device=device, address=address, rows=len(rows), **man_query
    )
    await lab.store.store_neighbor_man_addresses(man, device, rows, rem)
    if mapped:
        loc = await lab.query("LLDP-MIB::lldpLocPortTable", device=device, address=address, **query)
        ports = sorted({e["local_port_num"] for e in entries})
        await lab.store.map_local_ports(
            loc,
            device,
            [
                {"local_port_num": p, "port_id_subtype": IF_NAME, "port_id": f"{name}-p{p}"}
                for p in ports
            ],
        )


def towards(chassis: str, port: str, name: str, caps: str = "20") -> dict[str, Any]:
    return {
        "remote_chassis_id_subtype": MAC,
        "remote_chassis_id": chassis,
        "remote_port_id_subtype": IF_NAME,
        "remote_port_id": port,
        "remote_sys_name": name,
        "remote_capabilities": caps,
    }


def node(t: Topology, node_id: str) -> Any:
    return next(n for n in t.nodes if n.id == node_id)


def links_between(t: Topology, a: str, b: str) -> list[Link]:
    return [link for link in t.links if {e.node for e in link.ends} == {a, b}]


A, B, C = "10.99.0.51", "10.99.0.52", "10.99.0.53"
CA, CB, CC, CX = (f"02:00:00:aa:5{i}:00" for i in range(4))


async def _pair(lab: Lab, b_port_for_a: str = "sw-b-p1") -> tuple[int, int]:
    """sw-a port 1 <-> sw-b port 1; sw-b reports ``b_port_for_a`` as sw-a's port."""
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    b = await switch(lab, B, "sw-b", CB)
    await lldp(lab, a, A, "sw-a", [neighbour(1, 1, **towards(CB, "sw-b-p1", "sw-b"))], {(1, 1): B})
    back = towards(CA, b_port_for_a.replace("sw-b", "sw-a"), "sw-a")
    await lldp(lab, b, B, "sw-b", [neighbour(1, 1, **back)], {(1, 1): A})
    return a, b


# --- Links (D3) -------------------------------------------------------------------


async def test_confirmed_link(lab: Lab) -> None:
    a, b = await _pair(lab)
    t = await read_topology(lab.store)
    (link,) = links_between(t, f"device:{a}", f"device:{b}")
    assert (link.link_class, link.methods, link.mutual_ports_disagree) == (
        "confirmed",
        ["topology-mutual-adjacency"],
        False,
    )
    assert len(link.entries) == 2 and {e.device_id for e in link.entries} == {a, b}
    assert [e.if_name for e in link.ends] == ["sw-a-p1", "sw-b-p1"]
    assert link.origin == "observed"
    assert [i["status"] for i in link.identity] == ["linked", "linked"]
    assert all(i["origin"] == "inferred" and i["methods"] for i in link.identity)
    assert not node(t, f"device:{a}").isolated


async def test_mutual_reports_with_other_ports_stay_one_sided(lab: Lab) -> None:
    a, b = await _pair(lab, b_port_for_a="sw-b-p2")  # sw-b says it sees sw-a's port 2
    t = await read_topology(lab.store)
    links = links_between(t, f"device:{a}", f"device:{b}")
    assert len(links) == 2
    assert {(x.link_class, x.mutual_ports_disagree) for x in links} == {("one_sided", True)}


async def test_one_sided_link_towards_an_unmanaged_neighbour(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    await lldp(lab, a, A, "sw-a", [neighbour(2, 1, **towards(CX, "eth0", "lab-ap-51", "10"))])
    t = await read_topology(lab.store)
    (link,) = t.links
    assert link.link_class == "one_sided" and not link.mutual_ports_disagree
    assert link.ends[1].node == f"lldp:{MAC}:{CX}" and link.ends[1].port_id == "eth0"
    assert link.identity == [
        {"end": 1, "origin": None, "status": "not_in_inventory", "methods": []}
    ]
    assert node(t, f"lldp:{MAC}:{CX}").role == "wlan_access_point"


async def test_local_port_not_mapped(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    await lldp(lab, a, A, "sw-a", [neighbour(7, 1, **towards(CX, "eth0", "x"))], mapped=False)
    (link,) = (await read_topology(lab.store)).links
    assert (link.ends[0].interface_id, link.ends[0].local_port_num) == (None, 7)


async def test_same_adjacency_over_lldp_and_cdp_is_one_link(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    b = await switch(lab, B, "sw-b", CB)
    await lldp(lab, a, A, "sw-a", [neighbour(1, 1, **towards(CB, "sw-b-p1", "sw-b"))], {(1, 1): B})
    cache = await lab.query("CISCO-CDP-MIB::cdpCacheTable", device=a, address=A)
    await lab.store.store_neighbors(
        cache,
        a,
        [neighbour(1, 1, remote_chassis_id="sw-b", remote_port_id="sw-b-p1", man_addresses=[B])],
    )
    t = await read_topology(lab.store)
    (link,) = links_between(t, f"device:{a}", f"device:{b}")
    assert sorted(e.protocol for e in link.entries) == ["cdp", "lldp"]


async def test_cdp_reports_confirmed_by_interface_names(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    b = await switch(lab, B, "sw-b", CB)
    for device, address, other, other_address in ((a, A, "sw-b", B), (b, B, "sw-a", A)):
        cache = await lab.query("CISCO-CDP-MIB::cdpCacheTable", device=device, address=address)
        await lab.store.store_neighbors(
            cache,
            device,
            [
                neighbour(
                    1, 1, remote_chassis_id=other, remote_port_id=f"{other}-p1",
                    man_addresses=[other_address],
                )
            ],
        )  # fmt: skip
    (link,) = links_between(await read_topology(lab.store), f"device:{a}", f"device:{b}")
    assert link.link_class == "confirmed"


# --- Nodes (D2) ------------------------------------------------------------------------


async def test_neighbour_of_two_devices_is_one_node(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    b = await switch(lab, B, "sw-b", CB)
    for device, address, name in ((a, A, "sw-a"), (b, B, "sw-b")):
        await lldp(
            lab, device, address, name, [neighbour(2, 1, **towards(CX, "eth0", "ap-x", "10"))]
        )
    t = await read_topology(lab.store)
    ap = node(t, f"lldp:{MAC}:{CX}")
    assert ap.kind == "unmanaged" and len(ap.entries) == 2
    assert ap.identity is not None and ap.identity["method"] == "topology-same-chassis"
    assert ap.identity["origin"] == "inferred" and len(ap.identity["evidence"]["inputs"]) == 2
    assert len([x for x in t.links if x.ends[1].node == ap.id]) == 2
    assert ap.group is None  # attached to two devices: never grouped


async def test_entries_without_chassis_are_separate_nodes(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    same = [neighbour(p, 1, remote_sys_name="same-name") for p in (1, 2)]
    await lldp(lab, a, A, "sw-a", same)
    t = await read_topology(lab.store)
    unmanaged = [n for n in t.nodes if n.kind == "unmanaged"]
    assert len(unmanaged) == 2 and all(n.id.startswith("entry:") for n in unmanaged)
    assert all(n.identity is None for n in unmanaged)


async def test_lldp_and_cdp_reports_of_one_neighbour_are_not_merged(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    await lldp(lab, a, A, "sw-a", [neighbour(2, 1, **towards(CX, "eth0", "ap-x"))])
    cache = await lab.query("CISCO-CDP-MIB::cdpCacheTable", device=a, address=A)
    await lab.store.store_neighbors(cache, a, [neighbour(2, 1, remote_chassis_id="ap-x")])
    t = await read_topology(lab.store)
    assert {n.id for n in t.nodes if n.kind == "unmanaged"} == {f"lldp:{MAC}:{CX}", "cdp:ap-x"}


async def test_conflict_ends_on_an_ambiguous_node(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    b = await switch(lab, B, "sw-b", CB)
    c = await lab.device(C, name="sw-c")
    # The chassis says sw-b, the management address says sw-c.
    await lldp(lab, a, A, "sw-a", [neighbour(1, 1, **towards(CB, "p", "?"))], {(1, 1): C})
    t = await read_topology(lab.store)
    (ambiguous,) = [n for n in t.nodes if n.kind == "ambiguous"]
    assert {x["device_id"] for x in ambiguous.candidates} == {b, c}
    (link,) = t.links
    assert link.ends[1].node == ambiguous.id and link.identity[0]["status"] == "conflict"
    assert links_between(t, f"device:{a}", f"device:{b}") == []
    assert node(t, f"device:{b}").isolated and node(t, f"device:{c}").isolated


async def test_report_of_itself_draws_no_link(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    await lldp(lab, a, A, "sw-a", [neighbour(1, 1, **towards(CA, "sw-a-p2", "sw-a"))], {(1, 1): A})
    t = await read_topology(lab.store)
    assert t.links == [] and node(t, f"device:{a}").self_reports
    assert node(t, f"device:{a}").isolated


# --- Isolated devices, tables, staleness, groups -------------------------------------


async def test_isolated_device_and_device_reported_by_another(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    b = await switch(lab, B, "sw-b", CB)  # reports nothing itself
    c = await switch(lab, C, "sw-c", CC)
    await lldp(lab, a, A, "sw-a", [neighbour(1, 1, **towards(CB, "sw-b-p1", "sw-b"))], {(1, 1): B})
    t = await read_topology(lab.store)
    assert not node(t, f"device:{b}").isolated  # sw-a reports an adjacency with it
    assert node(t, f"device:{c}").isolated
    assert node(t, f"device:{c}").neighbor_tables == {
        "lldp": None, "lldp_man_addr": None, "cdp": None
    }  # fmt: skip


async def test_neighbour_table_states(lab: Lab) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA)
    await lab.query(
        "LLDP-MIB::lldpRemTable", device=a, address=A, outcome="not_available", rows=0,
        indicator="noSuchObject",
    )  # fmt: skip
    b = await switch(lab, B, "sw-b", CB)
    await lldp(lab, b, B, "sw-b", [neighbour(2, 1, **towards(CX, "eth0", "x"))])
    await lab.query(
        "LLDP-MIB::lldpRemTable", device=b, address=B, outcome="no_response", rows=0,
        at=timedelta(hours=1),
    )  # fmt: skip
    t = await read_topology(lab.store)
    assert node(t, f"device:{a}").neighbor_tables["lldp"] == "not_available"
    assert node(t, f"device:{b}").neighbor_tables["lldp"] == "no_response"
    assert len(t.links) == 1  # sw-b's earlier entry is kept


async def test_staleness_of_links_and_nodes(lab: Lab, clock: Clock) -> None:
    a, b = await _pair(lab)
    c = await switch(lab, C, "sw-c", CC)
    await lldp(lab, c, C, "sw-c", [neighbour(3, 1, **towards(CX, "eth0", "x"))])
    clock.advance(timedelta(days=8))
    # A later run reads sw-a only: its side of the pair is current again.
    run = await lab.run()
    at = timedelta(days=8)
    await lab.device(A, name="sw-a", chassis=Chassis(MAC, CA), run=run, at=at)
    await lldp(
        lab, a, A, "sw-a", [neighbour(1, 1, **towards(CB, "sw-b-p1", "sw-b"))], {(1, 1): B},
        run=run, at=at,
    )  # fmt: skip
    t = await read_topology(lab.store)
    (pair,) = links_between(t, f"device:{a}", f"device:{b}")
    assert pair.link_class == "confirmed" and not pair.stale  # one side is current
    assert {e.device_id: e.stale for e in pair.entries} == {a: False, b: True}
    (only_c,) = [x for x in t.links if x.ends[0].node == f"device:{c}"]
    assert only_c.stale and node(t, f"lldp:{MAC}:{CX}").stale
    assert node(t, f"device:{c}").stale and not node(t, f"device:{a}").stale


@pytest.mark.parametrize(("phones", "grouped"), [(3, True), (2, False)])
async def test_group_of_phones(lab: Lab, phones: int, grouped: bool) -> None:
    await lab.run()
    a = await switch(lab, A, "sw-a", CA, ports=6)
    entries = [
        neighbour(p, 1, **towards(f"02:00:00:aa:5f:0{p}", "eth0", f"ph-{p}", "24"))
        for p in range(1, phones + 1)
    ]
    entries.append(neighbour(6, 1, **towards(CX, "eth0", "ap", "10")))
    await lldp(lab, a, A, "sw-a", entries)
    t = await read_topology(lab.store)
    phone_nodes = [n for n in t.nodes if n.role == "telephone"]
    assert len(phone_nodes) == phones  # bridge and telephone: telephone first
    if grouped:
        (group,) = t.groups
        assert (group.id, group.kind, group.device_id) == (f"group:{a}:telephone", "telephone", a)
        assert group.members == sorted(n.id for n in phone_nodes) and not group.stale
        assert all(n.group == group.id for n in phone_nodes)
    else:
        assert t.groups == [] and all(n.group is None for n in phone_nodes)
    assert node(t, f"lldp:{MAC}:{CX}").group is None  # one access point: no group


async def test_reading_writes_nothing(lab: Lab, engine: AsyncEngine) -> None:
    await _pair(lab)
    before = await all_rows_text(engine)
    await read_topology(lab.store)
    assert await all_rows_text(engine) == before

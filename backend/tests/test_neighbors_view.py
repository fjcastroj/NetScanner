# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Neighbour view from stored fixtures (device-neighbors spec, add-device-neighbors D2-D7).

The lab cases (lab-sw-01's five neighbours, srx-01 without neighbours) are in
``test_discovery_lab.py``; these build the rarer cases record by record.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.neighbors import DeviceNeighbors, NeighborView, device_neighbors
from netscanner.store.identity import Chassis
from netscanner.store.models import (
    collection_runs,
    devices,
    neighbor_entries,
    run_devices,
    snmp_queries,
)
from netscanner.store.service import Store

from .conftest import Clock
from .store_lab import Lab

pytestmark = pytest.mark.db

CHASSIS = Chassis(4, "02:00:00:00:00:41")


@pytest.fixture
def lab(store: Store, engine: AsyncEngine) -> Lab:
    return Lab(store, engine)


async def neighbours_of(lab: Lab, device: int) -> DeviceNeighbors:
    return await device_neighbors(lab.store, device)


def by_index(view: DeviceNeighbors) -> dict[int, NeighborView]:
    return {n.record.key["remote_index"]: n for n in view.items}


async def lldp_entries(lab: Lab, device: int, entries: list[dict[str, Any]], **query: Any) -> int:
    rem = await lab.query("LLDP-MIB::lldpRemTable", device=device, rows=len(entries), **query)
    await lab.store.store_neighbors(rem, device, entries)
    return rem


async def lldp_addresses(
    lab: Lab, device: int, rem: int, rows: list[dict[str, Any]], **query: Any
) -> int:
    man = await lab.query("LLDP-MIB::lldpRemManAddrTable", device=device, rows=len(rows), **query)
    await lab.store.store_neighbor_man_addresses(man, device, rows, rem)
    return man


def entry(index: int, port: int = 1, **fields: Any) -> dict[str, Any]:
    return {"local_port_num": port, "remote_index": index, **fields}


def address(index: int, value: str, port: int = 1) -> dict[str, Any]:
    return {"local_port_num": port, "remote_index": index, "address": value}


# --- Match (D3) ----------------------------------------------------------------


async def test_methods_that_disagree_give_a_conflict(lab: Lab) -> None:
    await lab.run()
    by_chassis = await lab.device("10.99.0.41", name="lab-sw-41", chassis=CHASSIS)
    by_address = await lab.device("10.99.0.42", name="lab-sw-42")
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    rem = await lldp_entries(
        lab,
        sw,
        [entry(1, remote_chassis_id_subtype=4, remote_chassis_id=CHASSIS.value)],
        address="10.99.0.40",
    )
    await lldp_addresses(lab, sw, rem, [address(1, "10.99.0.42")], address="10.99.0.40")
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.match.status == "conflict" and n.match.origin == "inferred"
    found = {d.device.id: d for d in n.match.devices}
    assert set(found) == {by_chassis, by_address}
    assert [m.method for m in found[by_chassis].methods] == ["neighbor-chassis-id"]
    assert [m.method for m in found[by_address].methods] == ["neighbor-management-address"]
    assert found[by_address].device.name == "lab-sw-42"
    evidence = found[by_address].methods[0].evidence
    assert evidence["origin"] == "inferred" and evidence["version"] == 1
    assert evidence["inputs"][1]["snapshot"] == {"address": "10.99.0.42", "source": "management"}
    assert n.candidacy is None  # a conflict is not "unlinked"


async def test_cdp_device_identifier_is_never_compared(lab: Lab) -> None:
    await lab.run()
    await lab.device("10.99.0.43", name="lab-sw-43", chassis=Chassis(7, "lab-sw-43"))
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    cache = await lab.query("CISCO-CDP-MIB::cdpCacheTable", device=sw, address="10.99.0.40")
    await lab.store.store_neighbors(
        cache,
        sw,
        [entry(1, port=10, remote_chassis_id="lab-sw-43", remote_sys_name="lab-sw-43")],
    )
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.match.status == "none"
    assert n.candidacy is not None and n.candidacy.reason == "management_addresses_unknown"


async def test_match_follows_the_inventory_without_changing_the_entry(
    lab: Lab, engine: AsyncEngine
) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    rem = await lldp_entries(lab, sw, [entry(1)], address="10.99.0.40")
    await lldp_addresses(lab, sw, rem, [address(1, "10.99.0.44")], address="10.99.0.40")
    (before,) = (await neighbours_of(lab, sw)).items
    assert before.match.status == "none"
    assert before.candidacy is not None and before.candidacy.reason == "not_recorded"
    stored = dict(await lab.one(neighbor_entries))
    # The advertised address is discovered later.
    found = await lab.device("10.99.0.44", name="lab-sw-44", at=timedelta(hours=1))
    (after,) = (await neighbours_of(lab, sw)).items
    assert after.match.status == "linked"
    assert [(d.device.id, d.device.name) for d in after.match.devices] == [(found, "lab-sw-44")]
    assert dict(await lab.one(neighbor_entries)) == stored


async def test_stale_record_still_matches_with_its_last_seen_time(lab: Lab, clock: Clock) -> None:
    await lab.run()
    target = await lab.device(
        "10.99.0.45", name="lab-sw-45", chassis=Chassis(4, "02:00:00:00:00:45")
    )
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    await lldp_entries(
        lab,
        sw,
        [entry(1, remote_chassis_id_subtype=4, remote_chassis_id="02:00:00:00:00:45")],
        address="10.99.0.40",
    )
    clock.advance(timedelta(days=30))
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.record.groups["entry"].stale
    assert n.match.status == "linked" and n.match.devices[0].device.id == target
    device_input = n.match.devices[0].methods[0].evidence["inputs"][1]
    assert device_input["table"] == "devices" and device_input["seen_at"]


# --- Candidacy (D4) --------------------------------------------------------------


async def _one_unlinked(lab: Lab, value: str = "10.99.0.46") -> tuple[int, int]:
    """lab-sw-40 with one LLDP entry advertising ``value``, which no device has."""
    run = await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    rem = await lldp_entries(lab, sw, [entry(1)], address="10.99.0.40")
    await lldp_addresses(lab, sw, rem, [address(1, value)], address="10.99.0.40")
    return run, sw


async def test_auth_failed_candidate(lab: Lab) -> None:
    run, sw = await _one_unlinked(lab)
    await lab.store.record_run_device(
        run, "10.99.0.46", "lldp", 1, found_from_device_id=sw, skip_reason="auth_failed"
    )
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.candidacy is not None and n.candidacy.reason is None
    (a,) = n.candidacy.addresses
    assert (a.address, a.result, a.run_id, a.reached_via, a.depth) == (
        "10.99.0.46",
        "auth_failed",
        run,
        "lldp",
        1,
    )
    assert a.found_from is not None and (a.found_from.id, a.found_from.name) == (sw, "lab-sw-40")


async def test_latest_run_wins(lab: Lab) -> None:
    first, sw = await _one_unlinked(lab)
    await lab.store.record_run_device(
        first, "10.99.0.46", "lldp", 1, found_from_device_id=sw, skip_reason="max_depth"
    )
    second = await lab.run()
    await lab.store.record_run_device(second, "10.99.0.46", "seed", 0, skip_reason="no_response")
    (n,) = (await neighbours_of(lab, sw)).items
    (a,) = n.candidacy.addresses  # type: ignore[union-attr]
    assert (a.run_id, a.result, a.reached_via, a.found_from) == (
        second,
        "no_response",
        "seed",
        None,
    )


async def test_run_interrupted_before_the_result(lab: Lab) -> None:
    run, sw = await _one_unlinked(lab)
    await lab.store.record_run_device(run, "10.99.0.46", "lldp", 1, found_from_device_id=sw)
    assert run in await lab.store.mark_interrupted_runs()
    (n,) = (await neighbours_of(lab, sw)).items
    (a,) = n.candidacy.addresses  # type: ignore[union-attr]
    assert (a.result, a.run_status) == ("unresolved", "interrupted")


async def test_addresses_never_retrieved(lab: Lab) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    rem = await lldp_entries(lab, sw, [entry(1)], address="10.99.0.40")
    # The address table was partial and stopped before this entry.
    await lldp_addresses(lab, sw, rem, [], address="10.99.0.40", outcome="partial")
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.man_addresses is None
    assert n.candidacy is not None and n.candidacy.reason == "management_addresses_unknown"


async def test_no_management_address_advertised(lab: Lab) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    rem = await lldp_entries(lab, sw, [entry(1)], address="10.99.0.40")
    await lldp_addresses(
        lab, sw, rem, [], address="10.99.0.40", outcome="empty", indicator="end_of_subtree"
    )
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.man_addresses == []
    assert n.candidacy is not None and n.candidacy.reason == "no_management_address"


# --- Local port, decodings and tables ------------------------------------------


async def test_local_port_states(lab: Lab) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    base = await lab.query("IF-MIB::ifTable", device=sw, address="10.99.0.40")
    await lab.store.store_if_table(base, sw, [{"if_index": 10, "if_descr": "port ten"}])
    await lldp_entries(lab, sw, [entry(1, port=3), entry(2, port=4)], address="10.99.0.40")
    loc = await lab.query("LLDP-MIB::lldpLocPortTable", device=sw, address="10.99.0.40")
    # Port 3 matches no rule; port 4 is not in the local port table at all.
    await lab.store.map_local_ports(
        loc, sw, [{"local_port_num": 3, "port_id_subtype": 7, "port_id": "unknown"}]
    )
    cache = await lab.query("CISCO-CDP-MIB::cdpCacheTable", device=sw, address="10.99.0.40")
    await lab.store.store_neighbors(cache, sw, [entry(7, port=99), entry(8, port=10)])
    items = {
        (n.protocol, n.record.key["remote_index"]): n for n in (await neighbours_of(lab, sw)).items
    }
    assert items[("lldp", 1)].local_port.state == "unmapped"
    assert items[("lldp", 1)].local_port.failure == "no-rule-matched"
    assert items[("lldp", 2)].local_port.state == "not_evaluated"
    assert items[("cdp", 7)].local_port.failure == "no-interface-with-ifindex"
    mapped = items[("cdp", 8)].local_port
    assert (mapped.state, mapped.if_index, mapped.failure) == ("mapped", 10, None)


async def test_capabilities_and_subtypes_decoded(lab: Lab) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    await lldp_entries(
        lab,
        sw,
        [
            entry(
                1,
                remote_chassis_id_subtype=4,
                remote_chassis_id="02:00:00:00:00:47",
                remote_port_id_subtype=5,
                remote_port_id="ge-0/0/1",
                remote_capabilities="28",
            )
        ],
        address="10.99.0.40",
    )
    cache = await lab.query("CISCO-CDP-MIB::cdpCacheTable", device=sw, address="10.99.0.40")
    await lab.store.store_neighbors(cache, sw, [entry(2, port=10, remote_capabilities="00000009")])
    items = {n.protocol: n for n in (await neighbours_of(lab, sw)).items}
    lldp, cdp = items["lldp"], items["cdp"]
    assert (lldp.chassis_subtype_name, lldp.port_subtype_name) == ("macAddress", "interfaceName")
    assert lldp.capabilities is not None
    assert (lldp.capabilities.raw, lldp.capabilities.names) == ("28", ["bridge", "router"])
    assert (lldp.capabilities.origin, lldp.capabilities.method) == (
        "observed",
        "lldp-capabilities-bits",
    )
    assert cdp.capabilities is not None and cdp.capabilities.names == ["router", "switch"]
    assert cdp.chassis_subtype_name is None


async def test_table_states(lab: Lab) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    rem = await lab.query(
        "LLDP-MIB::lldpRemTable",
        device=sw,
        address="10.99.0.40",
        outcome="not_available",
        rows=0,
        indicator="noSuchObject",
    )
    view = await neighbours_of(lab, sw)
    assert view.items == []
    state = view.tables["LLDP-MIB::lldpRemTable"]
    assert state is not None and (state.query_id, state.outcome, state.indicator) == (
        rem,
        "not_available",
        "noSuchObject",
    )
    assert view.tables["CISCO-CDP-MIB::cdpCacheTable"] is None  # never queried


async def test_entries_kept_after_a_table_did_not_answer(lab: Lab) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    cache = await lab.query("CISCO-CDP-MIB::cdpCacheTable", device=sw, address="10.99.0.40")
    await lab.store.store_neighbors(cache, sw, [entry(1, port=10, remote_sys_name="lab-sw-48")])
    run = await lab.run()
    silent = await lab.query(
        "CISCO-CDP-MIB::cdpCacheTable",
        device=sw,
        address="10.99.0.40",
        run=run,
        at=timedelta(days=1),
        outcome="no_response",
        rows=0,
    )
    view = await neighbours_of(lab, sw)
    assert [n.record.groups["entry"].values["remote_sys_name"] for n in view.items] == ["lab-sw-48"]
    state = view.tables["CISCO-CDP-MIB::cdpCacheTable"]
    assert state is not None and (state.query_id, state.outcome) == (silent, "no_response")


# --- Read-only (3.5) ------------------------------------------------------------


async def test_reading_writes_nothing(lab: Lab, engine: AsyncEngine) -> None:
    _, sw = await _one_unlinked(lab)

    async def snapshot() -> tuple[Any, ...]:
        async with engine.connect() as conn:
            counts = [
                await conn.scalar(select(func.count()).select_from(t))
                for t in (snmp_queries, collection_runs, run_devices, devices)
            ]
            rows = [dict(r._mapping) for r in await conn.execute(select(neighbor_entries))]
        return (*counts, rows)

    before = await snapshot()
    await neighbours_of(lab, sw)
    assert await snapshot() == before


async def test_absent_entry_is_still_returned(lab: Lab) -> None:
    await lab.run()
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    await lldp_entries(lab, sw, [entry(1), entry(2)], address="10.99.0.40")
    run = await lab.run()
    await lldp_entries(lab, sw, [entry(1)], address="10.99.0.40", run=run, at=timedelta(days=1))
    items = by_index(await neighbours_of(lab, sw))
    assert set(items) == {1, 2}
    assert items[1].record.groups["entry"].presence.state == "present"
    assert items[2].record.groups["entry"].presence.state == "absent"


# --- Network-address chassis id (fix-lldp-binary-identifiers D5) ---------------


async def _phone(lab: Lab, chassis: str, addresses: list[str] | None = None) -> int:
    """lab-sw-40 with one LLDP neighbour whose chassis id has subtype networkAddress."""
    sw = await lab.device("10.99.0.40", name="lab-sw-40")
    rem = await lldp_entries(
        lab,
        sw,
        [
            entry(
                1,
                remote_chassis_id_subtype=5,
                remote_chassis_id=chassis,
                remote_sys_name="lab-ph-42",
            )
        ],
        address="10.99.0.40",
    )
    rows = [address(1, a) for a in addresses or []]
    await lldp_addresses(
        lab, sw, rem, rows, address="10.99.0.40", outcome="ok" if rows else "empty",
        indicator=None if rows else "end_of_subtree",
    )  # fmt: skip
    return sw


async def test_linked_by_a_network_address_chassis_alone(lab: Lab) -> None:
    await lab.run()
    phone = await lab.device("10.99.0.42", name="lab-ph-42")
    sw = await _phone(lab, "10.99.0.42")
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.man_addresses == [] and n.match.status == "linked"
    (linked,) = n.match.devices
    assert linked.device.id == phone
    (support,) = linked.methods
    assert (support.method, support.version) == ("neighbor-chassis-address", 1)
    entry_input, address_input = support.evidence["inputs"]
    assert entry_input["snapshot"] == {
        "remote_chassis_id_subtype": 5,
        "remote_chassis_id": "10.99.0.42",
    }
    assert address_input["table"] == "device_addresses"
    assert address_input["snapshot"] == {"address": "10.99.0.42", "source": "management"}


async def test_chassis_address_and_management_address_agree(lab: Lab) -> None:
    await lab.run()
    phone = await lab.device("10.99.0.42", name="lab-ph-42")
    sw = await _phone(lab, "10.99.0.42", ["10.99.0.42"])
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.match.status == "linked" and [d.device.id for d in n.match.devices] == [phone]
    assert {m.method for m in n.match.devices[0].methods} == {
        "neighbor-chassis-address",
        "neighbor-management-address",
    }


async def test_chassis_address_and_management_address_disagree(lab: Lab) -> None:
    await lab.run()
    one = await lab.device("10.99.0.42", name="lab-ph-42")
    other = await lab.device("10.99.0.43", name="lab-sw-43")
    sw = await _phone(lab, "10.99.0.42", ["10.99.0.43"])
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.match.status == "conflict"
    assert {d.device.id: [m.method for m in d.methods] for d in n.match.devices} == {
        one: ["neighbor-chassis-address"],
        other: ["neighbor-management-address"],
    }


async def test_network_address_chassis_stored_as_hexadecimal_is_not_an_address(lab: Lab) -> None:
    await lab.run()
    await lab.device("10.99.0.42", name="lab-ph-42")
    sw = await _phone(lab, "06:02:00:00:00:00:01")
    (n,) = (await neighbours_of(lab, sw)).items
    assert n.match.status == "none"
    assert n.candidacy is not None and n.candidacy.reason == "no_management_address"

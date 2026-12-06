# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Discovery runs over the simulated lab (task 5.6, device-discovery spec).

The fixture of design D4 serves each lab device from its own snmpsim under
the lab community; unmapped lab addresses go to a silent scripted agent and
203.0.113.10, outside the scope, to a canary agent that must never receive a
datagram.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.neighbors import (
    DeviceNeighbors,
    NeighborView,
    device_neighbors,
    read_all_neighbors,
    read_device_neighbors,
)
from netscanner.snmp.walker import SnmpLimits
from netscanner.store.runs import RunLimits
from netscanner.store.service import Store, utcnow
from netscanner.topology import Link, Node, Topology, read_topology

from .conftest import DiscoveryLab, all_rows_text
from .discovery_run import Network, Run, discover
from .snmp_agent import Behaviour, ScriptedAgent

pytestmark = [pytest.mark.db, pytest.mark.lab]

SRX, SW1, SW2, SILENT, EXTERNAL = (
    "10.99.0.13",
    "10.99.0.2",
    "10.99.0.3",
    "10.99.0.9",
    "203.0.113.10",
)
SW3 = "10.99.0.4"  # add-topology-view D9
LAB_CREDENTIAL = {"version": "2c", "community": "netscanner-lab"}
REASONS = {
    "out_of_scope", "excluded", "special_address", "already_known", "max_depth",
    "limit_reached", "no_response", "auth_failed", "query_error",
}  # fmt: skip
# Every table discovery may query on a device (design D8 and its fallbacks).
DISCOVERY_OBJECTS = {
    "SNMPv2-MIB::system", "LLDP-MIB::lldpLocalSystemData", "IP-MIB::ipAddressTable",
    "IP-MIB::ipAddrTable", "IF-MIB::ifTable", "IF-MIB::ifXTable",
    "ENTITY-MIB::entPhysicalTable", "LLDP-MIB::lldpLocPortTable", "LLDP-MIB::lldpRemTable",
    "LLDP-MIB::lldpRemManAddrTable", "CISCO-CDP-MIB::cdpCacheTable",
    "IP-MIB::ipNetToPhysicalTable", "IP-MIB::ipNetToMediaTable",
    # Forwarding tables, after the IP-MAC tables (add-host-location D1).
    "BRIDGE-MIB::dot1dBasePortTable", "IF-MIB::ifStackTable",
    "Q-BRIDGE-MIB::dot1qTpFdbTable", "BRIDGE-MIB::dot1dTpFdbTable",
    "Q-BRIDGE-MIB::dot1qVlanCurrentTable",
}  # fmt: skip
FORWARDING_OBJECTS = (
    "BRIDGE-MIB::dot1dBasePortTable", "IF-MIB::ifStackTable",
    "Q-BRIDGE-MIB::dot1qTpFdbTable", "BRIDGE-MIB::dot1dTpFdbTable",
    "Q-BRIDGE-MIB::dot1qVlanCurrentTable",
)  # fmt: skip


@dataclass
class Lab:
    network: Network
    silent: ScriptedAgent
    canary: ScriptedAgent
    engine: AsyncEngine
    secret_key: str

    async def discover(self, **kwargs: object) -> Run:
        kwargs.setdefault("credential", LAB_CREDENTIAL)
        return await discover(self.engine, self.secret_key, self.network, **kwargs)  # type: ignore[arg-type]


@pytest.fixture
async def lab(
    discovery_lab: DiscoveryLab, engine: AsyncEngine, store_settings: Settings
) -> AsyncIterator[Lab]:
    silent = ScriptedAgent({}, community="netscanner-lab", behaviour=Behaviour(stop_after=0))
    canary = ScriptedAgent({}, community="netscanner-lab")
    async with silent, canary:
        network = Network({**discovery_lab.ports, EXTERNAL: canary.port}, default=silent.port)
        yield Lab(network, silent, canary, engine, store_settings.secret_key.get_secret_value())
        assert canary.requests == 0  # outside the scope: never a datagram


async def scalar(engine: AsyncEngine, sql: str, **params: object) -> object:
    async with engine.connect() as conn:
        return await conn.scalar(text(sql), params)


def assert_one_device_or_reason(devices: list[dict]) -> None:
    for d in devices:
        assert (d["device_id"] is None) != (d["skip_reason"] is None), d
        if d["skip_reason"] is not None:
            assert d["skip_reason"] in REASONS


async def assert_report_matches(run: Run) -> dict:
    report = await run.report()
    devices = await run.devices()
    assert report["reached"] == len(devices)
    assert report["devices"] == len({d["device_id"] for d in devices if d["device_id"]})
    reasons: dict[str, int] = {}
    for d in devices:
        if d["skip_reason"]:
            reasons[d["skip_reason"]] = reasons.get(d["skip_reason"], 0) + 1
    assert report["reasons"] == reasons
    by_way: dict[str, int] = {}
    for d in devices:
        by_way[d["reached_via"]] = by_way.get(d["reached_via"], 0) + 1
    assert report["reached_by"] == by_way
    queries = await run.queries()
    assert sum(o["count"] for o in report["outcomes"]) == len(queries)
    summary = (await run.run())["summary"]
    assert summary["reported_datagrams"] == sum(q["request_count"] for q in queries)
    return report


async def test_end_to_end_lab_run(lab: Lab) -> None:
    started = time.monotonic()
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    elapsed = time.monotonic() - started
    assert run.status == "completed"
    found = await run.by_address()
    assert found[SRX]["device_id"] and found[SRX]["reached_via"] == "seed"
    assert found[SW1]["device_id"] and found[SW1]["reached_via"] == "seed"
    assert found[SW2]["device_id"] and found[SW2]["reached_via"] == "lldp"
    assert (
        found[SW2]["depth"] == 1 and found[SW2]["found_from_device_id"] == found[SW1]["device_id"]
    )
    # lab-sw-03 (add-topology-view) is reached through LLDP from lab-sw-01; its
    # own neighbours' addresses are already candidates, so they add no record.
    assert found[SW3]["device_id"] and found[SW3]["reached_via"] == "lldp"
    assert found[SW3]["depth"] == 1
    assert found[EXTERNAL]["skip_reason"] == "out_of_scope"
    assert found[SILENT]["skip_reason"] == "no_response"
    assert len({found[a]["device_id"] for a in (SRX, SW1, SW2, SW3)}) == 4
    assert_one_device_or_reason(await run.devices())
    assert len(await run.devices()) == 6
    report = await assert_report_matches(run)
    assert report["reasons"] == {"no_response": 1, "out_of_scope": 1}
    assert report["devices"] == report["new_devices"] == 4

    # srx-01: its 259 interfaces, its addresses and its IP-MAC entries.
    srx = found[SRX]["device_id"]
    count = "SELECT count(*) FROM {} WHERE device_id = :d"
    assert await scalar(lab.engine, count.format("interfaces"), d=srx) == 259
    assert await scalar(lab.engine, count.format("device_addresses"), d=srx) > 0
    assert await scalar(lab.engine, count.format("ip_mac_entries"), d=srx) > 0
    # srx-01 has no ENTITY-MIB and no "model" keyword: the Juniper rule infers its model.
    # lab-sw-01's synthetic sysDescr is not in the captured format: nothing is inferred.
    model = "SELECT model, software_version, model_origin FROM devices WHERE id = :d"
    async with lab.engine.connect() as conn:
        srx_model = (await conn.execute(text(model), {"d": srx})).mappings().one()
        sw1_model = (
            (await conn.execute(text(model), {"d": found[SW1]["device_id"]})).mappings().one()
        )
    assert dict(srx_model) == {
        "model": "srx1500", "software_version": "19.4R3.11", "model_origin": "inferred"
    }  # fmt: skip
    assert sw1_model["model"] is None
    # lab-sw-02: IP-MAC fallback, its entries recording ipNetToMediaTable as their source.
    sources = await scalar(
        lab.engine,
        "SELECT array_agg(DISTINCT q.mib_object) FROM ip_mac_entries e"
        " JOIN snmp_queries q ON q.id = e.last_query_id WHERE e.device_id = :d",
        d=found[SW2]["device_id"],
    )
    assert sources == ["IP-MIB::ipNetToMediaTable"]
    # Every query of a reached device is recorded with its outcome, and only the
    # tables of discovery are queried (add-device-neighbors adds no query).
    queries = await run.queries()
    for address in (SRX, SW1, SW2):
        objects = {q["mib_object"] for q in queries if q["target_address"] == address}
        assert {"SNMPv2-MIB::system", "IF-MIB::ifTable", "LLDP-MIB::lldpRemTable"} <= objects
        assert objects <= DISCOVERY_OBJECTS, objects - DISCOVERY_OBJECTS
    # lab-sw-01's five LLDP neighbours; lab-cam-01 advertises no management
    # address, confirmed by the complete lldpRemManAddrTable query of the run.
    async with lab.engine.connect() as conn:
        neighbours = {
            r["remote_sys_name"]: r
            for r in (
                await conn.execute(
                    text(
                        "SELECT remote_sys_name, man_addresses, man_addr_origin,"
                        " man_addr_last_query_id FROM neighbor_entries WHERE device_id = :d"
                    ),
                    {"d": found[SW1]["device_id"]},
                )
            ).mappings()
        }
    assert {n: [str(a) for a in r["man_addresses"] or []] for n, r in neighbours.items()} == {
        "lab-sw-02": [SW2],
        "lab-ap-01": [EXTERNAL],
        "lab-dev-01": [SRX],  # srx-01's own LLDP system name, derived from its capture
        "lab-ph-01": [SILENT],
        "lab-cam-01": [],
        "lab-sw-03": [SW3],
    }
    cam = neighbours["lab-cam-01"]
    man_q = [
        q["id"]
        for q in queries
        if q["target_address"] == SW1 and q["mib_object"] == "LLDP-MIB::lldpRemManAddrTable"
    ]
    assert (cam["man_addresses"], cam["man_addr_origin"], [cam["man_addr_last_query_id"]]) == (
        None,
        "observed",
        man_q,
    )
    print("\nlab end-to-end run", f"{elapsed:.1f} s", report, await run.devices(), sep="\n")


async def rows(engine: AsyncEngine, sql: str, **params: object) -> list[dict]:
    async with engine.connect() as conn:
        return [dict(r) for r in (await conn.execute(text(sql), params)).mappings()]


async def test_forwarding_tables_of_the_lab(lab: Lab) -> None:
    run = await lab.discover(seeds=[SRX, SW1], max_depth=1)
    assert run.status == "completed"
    found = await run.by_address()
    queries = await run.queries()
    outcomes = {
        address: {
            q["mib_object"]: q["outcome"]
            for q in queries
            if q["target_address"] == address and q["mib_object"] in FORWARDING_OBJECTS
        }
        for address in (SRX, SW1, SW2, SW3)
    }
    assert outcomes[SW1] == {
        "BRIDGE-MIB::dot1dBasePortTable": "ok",
        "IF-MIB::ifStackTable": "ok",
        "Q-BRIDGE-MIB::dot1qTpFdbTable": "ok",
        "Q-BRIDGE-MIB::dot1qVlanCurrentTable": "ok",
    }
    # Lab limitation (design D1): snmpsim answers noSuchInstance to a GET of
    # any missing OID, so a table the lab does not hold is classified ``empty``
    # here, not ``not_available``. A noSuchObject entry in the snmprec data
    # would fix the GET but breaks GETNEXT/GETBULK, which then return
    # noSuchObject varbinds; the lab data and the SNMP client stay as they are,
    # and the scripted-agent tests cover ``not_available``.
    assert outcomes[SW2] == {
        "BRIDGE-MIB::dot1dBasePortTable": "ok",
        "IF-MIB::ifStackTable": "empty",
        "Q-BRIDGE-MIB::dot1qTpFdbTable": "empty",
        "BRIDGE-MIB::dot1dTpFdbTable": "ok",
    }
    assert outcomes[SW3] == {
        "BRIDGE-MIB::dot1dBasePortTable": "ok",
        "IF-MIB::ifStackTable": "empty",
        "Q-BRIDGE-MIB::dot1qTpFdbTable": "empty",
        "BRIDGE-MIB::dot1dTpFdbTable": "empty",
    }
    # srx-01 is not a bridge: nothing is read after the gate.
    assert list(outcomes[SRX]) == ["BRIDGE-MIB::dot1dBasePortTable"]
    assert outcomes[SRX]["BRIDGE-MIB::dot1dBasePortTable"] != "ok"

    sw1, sw2, sw3 = (found[a]["device_id"] for a in (SW1, SW2, SW3))
    entries = await rows(
        lab.engine,
        "SELECT e.device_id, e.fdb_id, e.bridge_port, e.vlan_id, e.vlan_failure,"
        " e.stack_failure, i.if_name AS port_name, b.if_name AS bridge_name"
        " FROM fdb_entries e LEFT JOIN interfaces i ON i.id = e.port_interface_id"
        " LEFT JOIN interfaces b ON b.id = e.interface_id",
    )
    on_sw1 = [e for e in entries if e["device_id"] == sw1]
    on_sw2 = [e for e in entries if e["device_id"] == sw2]
    # Only learned entries: the self and mgmt entries are discarded.
    assert (len(on_sw1), len(on_sw2)) == (40, 6)
    assert not [e for e in entries if e["device_id"] == sw3]
    assert {e["vlan_id"] for e in on_sw1} == {10, 20}
    unit = [e for e in on_sw1 if e["bridge_port"] == 24]
    assert unit and all(
        (e["bridge_name"], e["port_name"], e["stack_failure"]) == ("ge-0/0/23.0", "ge-0/0/23", None)
        for e in unit
    )
    aggregate = [e for e in on_sw1 if e["bridge_port"] == 25]
    assert aggregate and all(
        (e["port_name"], e["stack_failure"]) == ("ae0", None) for e in aggregate
    )
    # With ifStackTable ``empty`` (see above) the bridge-port interface is its
    # own port, without stack_table_unavailable.
    assert all(
        (e["fdb_id"], e["vlan_id"], e["vlan_failure"], e["stack_failure"])
        == (None, None, "bridge_mib", None)
        for e in on_sw2
    )
    members = await rows(
        lab.engine,
        "SELECT a.if_name AS aggregate, m.if_name AS member FROM aggregate_members g"
        " JOIN interfaces a ON a.id = g.aggregate_interface_id"
        " JOIN interfaces m ON m.id = g.member_interface_id ORDER BY m.if_name",
    )
    assert members == [
        {"aggregate": "ae0", "member": "ge-0/0/24"},
        {"aggregate": "ae0", "member": "ge-0/0/25"},
    ]
    attempts = await rows(
        lab.engine,
        "SELECT a.device_id, a.status, q.mib_object FROM fdb_attempts a"
        " LEFT JOIN snmp_queries q ON q.id = a.query_id WHERE a.run_id = :r",
        r=run.run_id,
    )
    assert {a["device_id"]: (a["status"], a["mib_object"]) for a in attempts} == {
        sw1: ("complete", "Q-BRIDGE-MIB::dot1qTpFdbTable"),
        sw2: ("complete", "BRIDGE-MIB::dot1dTpFdbTable"),
        sw3: ("complete", "BRIDGE-MIB::dot1dTpFdbTable"),  # both ``empty`` (see above)
        found[SRX]["device_id"]: ("not_bridge", None),
    }


async def test_max_depth_zero_records_neighbour_without_query(lab: Lab) -> None:
    run = await lab.discover(seeds=[SW1], max_depth=0)
    assert run.status == "completed"
    found = await run.by_address()
    assert found[SW2]["skip_reason"] == "max_depth" and found[SW2]["first_query_id"] is None
    assert not [q for q in await run.queries() if q["target_address"] == SW2]
    assert_one_device_or_reason(await run.devices())
    await assert_report_matches(run)


async def test_excluded_neighbour_is_not_queried(lab: Lab) -> None:
    run = await lab.discover(seeds=[SW1], max_depth=1, exclusions=["10.99.0.3/32"])
    assert run.status == "completed"
    found = await run.by_address()
    assert found[SW2]["skip_reason"] == "excluded"
    assert not [q for q in await run.queries() if q["target_address"] == SW2]
    assert_one_device_or_reason(await run.devices())
    await assert_report_matches(run)


async def test_ip_mac_following_with_small_timeout(lab: Lab) -> None:
    # lab-sw-01's IP-MAC table lists srx-01, lab-sw-02 and the silent address.
    limits = SnmpLimits(timeout=0.2, retries=0)
    started = time.monotonic()
    run = await lab.discover(seeds=[SW1], max_depth=1, follow_ip_mac=True, snmp_limits=limits)
    elapsed = time.monotonic() - started
    assert run.status == "completed"
    found = await run.by_address()
    # LLDP candidates come before IP-MAC ones, and since add-device-neighbors
    # lab-sw-01 also advertises srx-01 and the silent address over LLDP: the
    # three lab addresses of its IP-MAC table are first recorded through LLDP.
    # IP-MAC following is still exercised by srx-01's own entries at depth 2.
    assert found[SW2]["device_id"] and found[SW2]["reached_via"] == "lldp"
    assert found[SRX]["device_id"] and found[SRX]["reached_via"] == "lldp"
    assert (
        found[SRX]["depth"] == 1 and found[SRX]["found_from_device_id"] == found[SW1]["device_id"]
    )
    assert found[SILENT]["skip_reason"] == "no_response" and found[SILENT]["reached_via"] == "lldp"
    assert found[EXTERNAL]["skip_reason"] == "out_of_scope"
    # srx-01's IP-MAC entries are candidates at depth 2 and none is queried: those in
    # the lab range are all srx-01's own addresses (already_known); the others are
    # outside the lab-only scope, checked before the depth (design D8).
    devices = await run.devices()
    from_srx = [d for d in devices if d["found_from_device_id"] == found[SRX]["device_id"]]
    assert from_srx and all(d["depth"] == 2 and d["first_query_id"] is None for d in from_srx)
    assert {d["reached_via"] for d in from_srx} == {"ip-mac"}
    lab_range = [d for d in from_srx if d["target_address"].startswith("10.99.0.")]
    assert lab_range and {d["skip_reason"] for d in lab_range} == {"already_known"}
    assert {d["skip_reason"] for d in from_srx} == {"already_known", "out_of_scope"}
    assert_one_device_or_reason(devices)
    report = await assert_report_matches(run)
    assert report["devices"] == 4  # lab-sw-03 too, through LLDP
    silent = [q for q in await run.queries() if q["outcome"] == "no_response"]
    assert [q["target_address"] for q in silent] == [SILENT]
    assert lab.silent.requests == 1  # one attempt at 0.2 s, no retries
    print(
        "\nIP-MAC following run",
        f"total {elapsed:.1f} s, run {report['duration_seconds']:.1f} s",
        f"{len(devices)} candidates, {len(silent)} timed out at 0.2 s",
        f"silent agent received {lab.silent.requests} datagrams",
        report["reasons"],
        report["summary"],
        sep="\n",
    )


async def test_max_candidates_counts_addresses_not_recorded(lab: Lab) -> None:
    limits = RunLimits(max_candidates=5, max_devices=256, max_datagrams=50000)
    run = await lab.discover(
        seeds=[SRX], max_depth=1, follow_ip_mac=True, limits=limits,
        snmp_limits=SnmpLimits(timeout=0.2, retries=0),
    )  # fmt: skip
    assert run.status == "completed"
    devices = await run.devices()
    assert len(devices) == 5
    summary = (await run.run())["summary"]
    assert summary["limits_reached"] == ["max_candidates"]
    assert summary["candidates_not_recorded"] > 0
    assert_one_device_or_reason(devices)
    await assert_report_matches(run)


async def test_max_devices_gives_limit_reached(lab: Lab) -> None:
    limits = RunLimits(max_candidates=4096, max_devices=1, max_datagrams=50000)
    run = await lab.discover(seeds=[SW1], max_depth=1, limits=limits)
    assert run.status == "completed"
    found = await run.by_address()
    assert found[SW1]["device_id"]
    assert found[SW2]["skip_reason"] == "limit_reached"
    assert not [q for q in await run.queries() if q["target_address"] == SW2]
    summary = (await run.run())["summary"]
    assert summary["limits_reached"] == ["max_devices"] and summary["devices_queried"] == 1
    assert_one_device_or_reason(await run.devices())
    await assert_report_matches(run)


async def test_max_datagrams_gives_limit_reached(lab: Lab) -> None:
    limits = RunLimits(max_candidates=4096, max_devices=256, max_datagrams=40)
    run = await lab.discover(seeds=[SW1, SW2], max_depth=1, limits=limits)
    assert run.status == "completed"
    summary = (await run.run())["summary"]
    assert summary["limits_reached"] == ["max_datagrams"]
    assert summary["budget_consumed"] <= 40
    assert summary["reported_datagrams"] == summary["budget_consumed"]  # v2c: no engine discovery
    queries = await run.queries()
    assert any(q["error_category"] == "request_limit" for q in queries)
    devices = await run.devices()
    assert_one_device_or_reason(devices)
    await assert_report_matches(run)
    print("\nmax_datagrams run", summary, devices, sep="\n")


# --- Neighbour view over the lab (add-device-neighbors, device-neighbors spec) --


def _neighbours_by_name(view: DeviceNeighbors) -> dict[str, NeighborView]:
    return {n.record.groups["entry"].values["remote_sys_name"]: n for n in view.items}


async def test_neighbour_view_after_the_lab_run(lab: Lab) -> None:
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert run.status == "completed"
    found = await run.by_address()
    store = Store(lab.engine)
    before = await scalar(lab.engine, "SELECT count(*) FROM snmp_queries")
    view = await device_neighbors(store, found[SW1]["device_id"])
    assert await scalar(lab.engine, "SELECT count(*) FROM snmp_queries") == before
    n = _neighbours_by_name(view)
    assert set(n) == {
        "lab-sw-02", "lab-ap-01", "lab-dev-01", "lab-ph-01", "lab-cam-01", "lab-sw-03"
    }  # fmt: skip
    for item in view.items:
        entry = item.record.groups["entry"]
        assert (item.protocol, entry.mib_object, entry.run_id) == (
            "lldp",
            "LLDP-MIB::lldpRemTable",
            run.run_id,
        )
        assert entry.presence.state == "present" and not entry.stale

    # srx-01 (seen as lab-dev-01, its anonymised LLDP name): linked by both methods.
    srx = n["lab-dev-01"]
    assert srx.match.status == "linked" and srx.match.origin == "inferred"
    (linked,) = srx.match.devices
    assert linked.device.id == found[SRX]["device_id"]
    methods = {m.method: m.evidence for m in linked.methods}
    assert set(methods) == {"neighbor-chassis-id", "neighbor-management-address"}
    assert methods["neighbor-chassis-id"]["inputs"][1]["snapshot"] == {
        "chassis_id_subtype": 4,
        "chassis_id": "02:00:00:00:00:16",
    }
    assert methods["neighbor-management-address"]["inputs"][0]["snapshot"] == {
        "man_addresses": [SRX]
    }
    assert (srx.local_port.state, srx.local_port.if_name) == ("mapped", "ge-0/0/23")
    assert srx.capabilities is not None and srx.capabilities.names == ["router"]

    # lab-sw-02 reports no chassis id: linked by its address only.
    sw2 = n["lab-sw-02"]
    assert [d.device.id for d in sw2.match.devices] == [found[SW2]["device_id"]]
    assert [m.method for m in sw2.match.devices[0].methods] == ["neighbor-management-address"]
    assert sw2.local_port.state == "mapped" and sw2.local_port.if_name == "ge-0/0/24"
    assert sw2.local_port.failure is None
    assert sw2.capabilities is not None and sw2.capabilities.names == ["bridge"]

    # Unlinked ones explain themselves.
    ap = n["lab-ap-01"]
    assert ap.match.status == "none" and ap.candidacy is not None
    assert [(a.address, a.result, a.run_id) for a in ap.candidacy.addresses] == [
        (EXTERNAL, "out_of_scope", run.run_id)
    ]
    assert ap.capabilities is not None and ap.capabilities.names == ["wlanAccessPoint"]
    ph = n["lab-ph-01"]
    # Its chassis id of subtype networkAddress (01 0a 63 00 09) is read as an
    # IPv4 address (fix-lldp-binary-identifiers D1, D7). No device answers on
    # it, so neighbor-chassis-address finds nothing to link.
    phone_entry = ph.record.groups["entry"].values
    assert (phone_entry["remote_chassis_id_subtype"], phone_entry["remote_chassis_id"]) == (
        5,
        SILENT,
    )
    assert ph.chassis_subtype_name == "networkAddress" and ph.match.status == "none"
    # Nothing stored by the run holds a replacement character.
    assert "�" not in await all_rows_text(lab.engine)
    (silent,) = ph.candidacy.addresses  # type: ignore[union-attr]
    assert (silent.address, silent.result, silent.reached_via, silent.depth) == (
        SILENT,
        "no_response",
        "seed",  # 10.99.0.9 is a seed of this run: its single record is that one
        0,
    )
    cam = n["lab-cam-01"]
    assert cam.man_addresses == []
    assert cam.candidacy is not None and cam.candidacy.reason == "no_management_address"

    # Remote system description, stored from lldpRemSysDesc of the same query.
    descriptions = {name: item.record.groups["entry"].values for name, item in n.items()}
    assert descriptions["lab-cam-01"]["remote_sys_desc"] == "lab-cam-01, synthetic lab device"
    assert descriptions["lab-dev-01"]["remote_sys_desc"].startswith(
        "Juniper Networks, Inc. srx1500"
    )
    assert descriptions["lab-sw-02"]["remote_port_desc"] == "port1"

    # srx-01: no neighbours, and its remote table answered empty.
    srx_view = await device_neighbors(store, found[SRX]["device_id"])
    assert srx_view.items == []
    remote = srx_view.tables["LLDP-MIB::lldpRemTable"]
    assert remote is not None and (remote.outcome, remote.run_id) == ("empty", run.run_id)


async def test_silent_neighbour_reached_through_lldp(lab: Lab) -> None:
    run = await lab.discover(seeds=[SW1], max_depth=1)
    assert run.status == "completed"
    found = await run.by_address()
    assert found[SRX]["device_id"] and found[SRX]["reached_via"] == "lldp"
    view = await device_neighbors(Store(lab.engine), found[SW1]["device_id"])
    ph = _neighbours_by_name(view)["lab-ph-01"]
    (silent,) = ph.candidacy.addresses  # type: ignore[union-attr]
    assert (silent.result, silent.reached_via, silent.depth, silent.run_id) == (
        "no_response",
        "lldp",
        1,
        run.run_id,
    )
    assert silent.found_from is not None and silent.found_from.id == found[SW1]["device_id"]


async def test_all_neighbours_equal_each_device_s(lab: Lab) -> None:
    """add-topology-view D1: one read of every device gives each device's view."""
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert run.status == "completed"
    store = Store(lab.engine)
    now = store.clock()
    before = await all_rows_text(lab.engine)
    async with lab.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        every = await read_all_neighbors(conn, now, store.stale_after)
        ids = await conn.scalar(text("SELECT array_agg(id ORDER BY id) FROM devices"))
        one_by_one = {d: await read_device_neighbors(conn, d, now, store.stale_after) for d in ids}
    assert set(every) == set(ids) and len(ids) == 4
    assert every == one_by_one
    found = await run.by_address()
    assert len(every[found[SW1]["device_id"]].items) == 6
    assert every[found[SRX]["device_id"]].items == []  # a device without entries is still there
    assert await all_rows_text(lab.engine) == before  # nothing written


# --- Topology over the lab (add-topology-view D9, topology-view spec) ------------


def _by_name(topology: Topology) -> dict[str, Node]:
    return {n.name or n.id: n for n in topology.nodes}


async def test_topology_of_the_lab(lab: Lab) -> None:
    run = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert run.status == "completed"
    found = await run.by_address()
    queries = await scalar(lab.engine, "SELECT count(*) FROM snmp_queries")
    topology = await read_topology(Store(lab.engine))
    assert await scalar(lab.engine, "SELECT count(*) FROM snmp_queries") == queries
    nodes = _by_name(topology)
    managed = {n.device_id for n in topology.nodes if n.kind == "managed"}
    assert managed == {found[a]["device_id"] for a in (SRX, SW1, SW2, SW3)}
    unmanaged = sorted(n.name for n in topology.nodes if n.kind == "unmanaged")
    assert unmanaged == [
        "lab-ap-01", "lab-cam-01", "lab-ph-01", "lab-ph-02", "lab-ph-03", "lab-ph-04", "lab-ph-05"
    ]  # fmt: skip
    assert [n for n in topology.nodes if n.kind == "ambiguous"] == []
    assert (len(topology.nodes), len(topology.links)) == (11, 11)

    sw1, sw2, sw3 = (f"device:{found[a]['device_id']}" for a in (SW1, SW2, SW3))
    srx = f"device:{found[SRX]['device_id']}"

    def between(a: str, b: str) -> list[Link]:
        return [x for x in topology.links if {e.node for e in x.ends} == {a, b}]

    # Confirmed: lab-sw-01 ge-0/0/22 <-> lab-sw-03 ge-0/0/0.
    (confirmed,) = between(sw1, sw3)
    assert confirmed.link_class == "confirmed" and confirmed.methods == [
        "topology-mutual-adjacency"
    ]
    assert {(e.node, e.if_name) for e in confirmed.ends} == {(sw1, "ge-0/0/22"), (sw3, "ge-0/0/0")}
    # Seen from one side: lab-sw-02 has no LLDP-MIB, srx-01 reports no neighbours.
    for other in (sw2, srx):
        (link,) = between(sw1, other)
        assert link.link_class == "one_sided" and not link.mutual_ports_disagree
        assert link.identity[0]["status"] == "linked" and link.identity[0]["origin"] == "inferred"
    # lab-ap-01, reported by both switches, is one node.
    ap = nodes["lab-ap-01"]
    assert ap.identity is not None and ap.identity["method"] == "topology-same-chassis"
    assert len(between(sw1, ap.id)) == len(between(sw3, ap.id)) == 1
    # The four phones of lab-sw-03 form one group; lab-ph-01 alone does not.
    (group,) = topology.groups
    assert (group.kind, group.device_id, len(group.members)) == (
        "telephone",
        found[SW3]["device_id"],
        4,
    )
    assert nodes["lab-ph-01"].group is None and nodes["lab-ph-01"].role == "telephone"
    # srx-01 reports nothing but lab-sw-01 reports it: not isolated.
    assert not _node(topology, srx).isolated
    assert _node(topology, srx).neighbor_tables["lldp"] == "empty"
    assert not any(n.isolated for n in topology.nodes)
    assert not any(n.stale for n in topology.nodes) and not any(x.stale for x in topology.links)


def _node(topology: Topology, node_id: str) -> Node:
    return next(n for n in topology.nodes if n.id == node_id)


async def test_topology_stale_after_a_run_without_lab_sw_03(lab: Lab) -> None:
    first = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1)
    assert first.status == "completed"
    sw3 = f"device:{(await first.by_address())[SW3]['device_id']}"
    await asyncio.sleep(1)
    between_runs = utcnow()
    await asyncio.sleep(1)
    second = await lab.discover(seeds=[SRX, SW1, SILENT], max_depth=1, exclusions=[f"{SW3}/32"])
    assert second.status == "completed"
    assert (await second.by_address())[SW3]["skip_reason"] == "excluded"
    # Stale: older than the moment between the two runs.
    topology = await read_topology(Store(lab.engine, stale_after=utcnow() - between_runs))
    sw1 = f"device:{(await second.by_address())[SW1]['device_id']}"
    links = {frozenset(e.node for e in x.ends): x for x in topology.links}
    confirmed = links[frozenset({sw1, sw3})]
    assert (
        confirmed.link_class == "confirmed" and not confirmed.stale
    )  # lab-sw-01's side is current
    assert {e.stale for e in confirmed.entries} == {True, False}
    only_sw3 = [x for x in topology.links if sw3 in {e.node for e in x.ends} and x is not confirmed]
    assert len(only_sw3) == 5 and all(x.stale for x in only_sw3)  # lab-ap-01 and four phones
    (group,) = topology.groups
    assert group.stale
    nodes = _by_name(topology)
    assert not nodes["lab-ap-01"].stale  # lab-sw-01 still reports it
    assert _node(topology, sw3).stale and not _node(topology, sw1).stale


async def test_firewall_discovered_alone_is_isolated(lab: Lab) -> None:
    run = await lab.discover(seeds=[SRX], max_depth=0)
    assert run.status == "completed"
    topology = await read_topology(Store(lab.engine))
    (srx,) = topology.nodes
    assert (srx.kind, srx.isolated, topology.links) == ("managed", True, [])
    assert srx.neighbor_tables["lldp"] == "empty"

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""``host_data`` of snapshots and their purge (add-host-location D9, D13), without a database.

The documents are minimal snapshots with the shape the store writes; their
MAC and IP addresses are locally administered and documentation addresses.
"""

from __future__ import annotations

import copy
from datetime import UTC, datetime

from netscanner.store.host_data import host_data_state, purge_snapshot, snapshot_managed_macs

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
MANAGED = "02:00:00:00:aa:01"
CHASSIS = "02:00:00:00:aa:02"
HOST = "02:00:00:00:00:10"


def ip_mac(mac: str, entry_type: str, ip: str = "192.0.2.10") -> dict:
    return {
        "id": 1,
        "key": {"if_index": 1, "ip_address": ip},
        "groups": {"entry": {"values": {"mac_address": mac, "entry_type": entry_type}}},
    }


def device(*entries: dict, fdb: list | None = None) -> dict:
    doc = {
        "id": 1,
        "groups": {"chassis": {"values": {"chassis_id_subtype": 4, "chassis_id": CHASSIS}}},
        "interfaces": [{"id": 1, "groups": {"base": {"values": {"phys_address": MANAGED}}}}],
        "neighbors": [{"id": 3}],
        "ip_mac": list(entries),
    }
    if fdb is not None:
        doc["fdb"] = fdb
    return doc


def snapshot(*devices: dict, version: int = 2, locations: list | None = None) -> dict:
    doc = {"schema_version": version, "run_id": 7, "devices": list(devices), "unanswered": []}
    if version == 2:
        doc["host_locations"] = locations or []
        doc["fdb_attempts"] = [{"device_id": 1, "status": "complete"}]
    return doc


def test_managed_macs_from_the_snapshot() -> None:
    assert snapshot_managed_macs(snapshot(device())) == {MANAGED, CHASSIS}


# --- host_data (D13): decided on data, not on the version -------------------------------


def test_version_1_with_end_host_ip_mac_entries_is_present() -> None:
    doc = snapshot(device(ip_mac(HOST, "dynamic")), version=1)
    assert host_data_state(doc) == {"host_data": "present", "host_data_removed_at": None}


def test_version_1_without_them_is_none_collected() -> None:
    doc = snapshot(device(ip_mac(MANAGED, "dynamic"), ip_mac(HOST, "local")), version=1)
    assert host_data_state(doc)["host_data"] == "none_collected"


def test_version_2_with_only_local_entries_is_none_collected() -> None:
    doc = snapshot(device(ip_mac(HOST, "local"), fdb=[]))
    assert host_data_state(doc)["host_data"] == "none_collected"


def test_version_2_with_only_end_host_ip_mac_entries_is_present() -> None:
    doc = snapshot(device(ip_mac(HOST, "static"), fdb=[]))
    assert host_data_state(doc)["host_data"] == "present"


def test_version_2_with_forwarding_entries_or_locations_is_present() -> None:
    assert host_data_state(snapshot(device(fdb=[{"id": 9}])))["host_data"] == "present"
    with_location = snapshot(device(fdb=[]), locations=[{"mac": HOST}])
    assert host_data_state(with_location)["host_data"] == "present"


# --- Purge (D9) ------------------------------------------------------------------------------


def test_purge_of_a_version_2_snapshot() -> None:
    doc = snapshot(
        device(ip_mac(HOST, "dynamic"), ip_mac(HOST, "local"), ip_mac(MANAGED, "other"),
               fdb=[{"id": 9}]),
        locations=[{"mac": HOST}],
    )  # fmt: skip
    original = copy.deepcopy(doc)
    purged = purge_snapshot(doc, NOW)
    assert doc == original  # the input is not changed
    assert purged is not None
    assert "host_locations" not in purged and "fdb" not in purged["devices"][0]
    assert [r["groups"]["entry"]["values"] for r in purged["devices"][0]["ip_mac"]] == [
        {"mac_address": HOST, "entry_type": "local"},
        {"mac_address": MANAGED, "entry_type": "other"},
    ]
    assert purged["host_data_removed_at"] == NOW.isoformat()
    # Everything else is unchanged, field by field.
    for key in original:
        if key not in ("devices", "host_locations"):
            assert purged[key] == original[key]
    for key in original["devices"][0]:
        if key not in ("fdb", "ip_mac"):
            assert purged["devices"][0][key] == original["devices"][0][key]
    assert host_data_state(purged) == {
        "host_data": "removed",
        "host_data_removed_at": NOW.isoformat(),
    }


def test_purge_of_a_version_1_snapshot() -> None:
    doc = snapshot(device(ip_mac(HOST, "dynamic"), ip_mac(HOST, "local")), version=1)
    purged = purge_snapshot(doc, NOW)
    assert purged is not None and purged["schema_version"] == 1
    assert [
        r["groups"]["entry"]["values"]["entry_type"] for r in purged["devices"][0]["ip_mac"]
    ] == ["local"]
    assert host_data_state(purged)["host_data"] == "removed"


def test_snapshot_without_end_host_data_is_left_unchanged() -> None:
    assert purge_snapshot(snapshot(device(ip_mac(HOST, "local"), fdb=[])), NOW) is None
    assert purge_snapshot(snapshot(device(), version=1), NOW) is None


def test_purged_snapshot_is_not_purged_again() -> None:
    purged = purge_snapshot(snapshot(device(fdb=[{"id": 9}])), NOW)
    assert purged is not None and purge_snapshot(purged, NOW) is None


# --- Unanswered candidates taken from IP-MAC entries (D9) ------------------------------------


def unanswered(address: str, way: str) -> dict:
    return {"target_address": address, "reached_via": way, "depth": 1, "answered": False}


def test_unanswered_ip_mac_candidates_are_end_host_data_and_purged() -> None:
    doc = snapshot(device(fdb=[]), version=1)
    doc["unanswered"] = [unanswered("192.0.2.20", "ip-mac"), unanswered("192.0.2.30", "lldp")]
    assert host_data_state(doc)["host_data"] == "present"
    purged = purge_snapshot(doc, NOW)
    assert purged is not None
    assert purged["unanswered"] == [unanswered("192.0.2.30", "lldp")]
    assert host_data_state(purged)["host_data"] == "removed"


def test_unanswered_candidates_of_other_ways_are_not_end_host_data() -> None:
    doc = snapshot(device(fdb=[]))
    doc["unanswered"] = [unanswered("192.0.2.30", "lldp"), unanswered("192.0.2.31", "seed")]
    assert host_data_state(doc)["host_data"] == "none_collected"
    assert purge_snapshot(doc, NOW) is None


# --- Version 2 snapshots written before the run-only content (D13) ----------------------------


def test_earlier_version_2_snapshot_with_history_is_read_and_purged() -> None:
    """Before group 7's review a version 2 snapshot also held history and earlier sightings."""
    history = {"id": 8, "present": False}
    doc = snapshot(
        device(ip_mac(HOST, "dynamic"), fdb=[{"id": 9, "present": True}, history]),
        locations=[{"mac": HOST, "sightings": [{"entry_id": 9}, {"entry_id": 7}]}],
    )
    assert host_data_state(doc) == {"host_data": "present", "host_data_removed_at": None}
    purged = purge_snapshot(doc, NOW)
    assert purged is not None and purged["schema_version"] == 2
    assert "fdb" not in purged["devices"][0] and "host_locations" not in purged
    assert host_data_state(purged) == {
        "host_data": "removed",
        "host_data_removed_at": NOW.isoformat(),
    }

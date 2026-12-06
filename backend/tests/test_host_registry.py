# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Registry, table spec and evidence rules of host location.

Task 3.2 of add-host-location (design D3, D6, D7, D16; data-provenance spec,
"Forwarding entries in provenance").
"""

from __future__ import annotations

import pytest

from netscanner.snmp.tables import get_table, parse_oid
from netscanner.store import registry
from netscanner.store.evidence import (
    RECORD_TABLES,
    EvidenceError,
    QueryInput,
    RecordInput,
    build_evidence,
)
from netscanner.store.registry import Origin

HOST_METHODS = {
    "fdb-bridge-port-ifindex": Origin.OBSERVED,
    "fdb-id-vlan": Origin.OBSERVED,
    "fdb-ifstack-lower-layer": Origin.OBSERVED,
    "host-port-role": Origin.INFERRED,
    "host-location-access-port": Origin.INFERRED,
    "host-location-candidates": Origin.INFERRED,
}
FDB = "Q-BRIDGE-MIB::dot1qTpFdbTable"


@pytest.mark.parametrize(("name", "origin"), HOST_METHODS.items())
def test_host_methods_registered(name: str, origin: Origin) -> None:
    method = registry.get_method(name)
    assert method.origin is origin
    assert method.version == 1
    assert method.description and method.assumptions


def test_interface_stack_table_registered() -> None:
    assert registry.check_mib_object("IF-MIB::ifStackTable") == "IF-MIB::ifStackTable"
    spec = get_table("IF-MIB::ifStackTable")
    # Only the status column is accessible; the layers are the index.
    assert spec.oid == parse_oid("1.3.6.1.2.1.31.1.2.1")
    assert spec.columns == {"ifStackStatus": 3}
    assert spec.probe == "ifStackStatus" and not spec.by_columns


def test_forwarding_entries_and_members_can_be_cited() -> None:
    assert {"fdb_entries", "aggregate_members"} <= RECORD_TABLES


def test_location_evidence_citing_a_forwarding_entry_with_a_snapshot() -> None:
    """The snapshot keeps explaining the location after the entry changes."""
    evidence = build_evidence(
        "host-location-access-port",
        Origin.INFERRED,
        [
            RecordInput(
                table="fdb_entries",
                id=17,
                snapshot={
                    "device": "lab-sw-01",
                    "bridge_port_interface": "ge-0/0/1",
                    "port": "ge-0/0/1",
                    "vlan_id": 10,
                    "bridge_port": 2,
                    "role": "access",
                    "signals": [],
                },
            ),
            RecordInput(table="aggregate_members", id=4, snapshot={"member": "ge-0/0/24"}),
        ],
    )
    assert evidence.to_json()["inputs"][0]["table"] == "fdb_entries"


def test_observed_translation_cites_references() -> None:
    evidence = build_evidence(
        "fdb-ifstack-lower-layer",
        Origin.OBSERVED,
        [
            QueryInput(mib_object="IF-MIB::ifStackTable", id=5),
            RecordInput(table="interfaces", id=9),
        ],
    )
    assert not evidence.has_snapshot()


@pytest.mark.parametrize("method", ["fdb-bridge-port-ifindex", "fdb-id-vlan"])
def test_observed_translation_with_a_snapshot_rejected(method: str) -> None:
    with pytest.raises(EvidenceError, match="references only"):
        build_evidence(
            method,
            Origin.OBSERVED,
            [QueryInput(mib_object=FDB, id=3, snapshot={"bridge_port": 2})],
        )


def test_inferred_location_without_a_snapshot_rejected() -> None:
    with pytest.raises(EvidenceError, match="snapshot"):
        build_evidence(
            "host-location-candidates", Origin.INFERRED, [RecordInput(table="fdb_entries", id=1)]
        )


def test_translation_methods_cannot_be_used_as_inferred() -> None:
    with pytest.raises(EvidenceError, match="is observed"):
        build_evidence(
            "fdb-id-vlan",
            Origin.INFERRED,
            [RecordInput(table="fdb_entries", id=1, snapshot={"vlan_id": 10})],
        )

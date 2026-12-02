# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Exporter attribution of NetFlow v5 datagrams (add-netflow-v5-input task 4.2)."""

from __future__ import annotations

from ipaddress import ip_address, ip_network

from netscanner.netflow.attribution import (
    Assignment,
    AssignmentStatus,
    Attributed,
    ExporterMap,
    Unattributed,
    default_gateways,
)
from netscanner.sflow.acceptance import build_agent_map
from netscanner.store.traffic import AddressRow

SRX, SW1, SW2 = 3, 1, 2
ROWS = [
    AddressRow(ip_address("10.99.0.13"), SRX, "management", 1),
    AddressRow(ip_address("192.0.2.1"), SRX, "address_table", 2),
    AddressRow(ip_address("10.99.0.2"), SW1, "management", 1),
    AddressRow(ip_address("10.99.0.3"), SW2, "management", 1),
    # 192.0.2.7 reported by two devices in the same run: ambiguous
    AddressRow(ip_address("192.0.2.7"), SW1, "address_table", 2),
    AddressRow(ip_address("192.0.2.7"), SW2, "address_table", 2),
    # the gateway of the lab network, also held by a device
    AddressRow(ip_address("10.99.0.1"), SW2, "address_table", 2),
    AddressRow(ip_address("127.0.0.1"), SRX, "address_table", 2),
]
ROUTE = (
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
    "eth0\t00000000\t0100630A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
    "eth0\t0000630A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n"
    "eth1\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n"
    "garbage line\n"
    "eth2\t00000000\tZZ\t0003\n"
)


def exporters(
    assignments: list[Assignment] | None = None,
    *,
    allowed: tuple[str, ...] = ("10.99.0.0/24",),
    source: bool = False,
    untrusted: tuple[str, ...] = (),
) -> ExporterMap:
    agents = build_agent_map(ROWS, allowed, ())
    return ExporterMap(
        assignments
        if assignments is not None
        else [Assignment(2055, 2055, ip_address("10.99.0.13"))],
        agents,
        ROWS,
        source_attribution=source,
        gateways=default_gateways(ROUTE),
        untrusted=[ip_network(u) for u in untrusted],
    )


def test_port_assigned_to_the_lab_firewall() -> None:
    found = exporters().attribute(2055, ip_address("203.0.113.254"))
    assert found == Attributed(
        SRX,
        ip_address("10.99.0.13"),
        "netflow-port-assignment",
        {
            "listen_port": 2055,
            "address": "10.99.0.13",
            "matched": {"device_id": SRX, "source": "management", "run_id": 1},
        },
    )


def test_assignment_by_an_address_table_address() -> None:
    m = exporters([Assignment(2056, 2057, ip_address("192.0.2.1"))])
    found = m.attribute(2057, None)
    assert isinstance(found, Attributed)
    assert found.device_id == SRX
    assert found.evidence["matched"] == {"device_id": SRX, "source": "address_table", "run_id": 2}


def test_unassigned_port_without_source_attribution() -> None:
    assert exporters().attribute(2056, ip_address("10.99.0.13")) == Unattributed("unknown_exporter")


def test_source_address_of_a_known_device() -> None:
    found = exporters(source=True).attribute(2056, ip_address("10.99.0.13"))
    assert isinstance(found, Attributed)
    assert (found.device_id, found.method) == (SRX, "netflow-source-address")
    assert found.evidence["listen_port"] == 2056


def test_source_mapped_ipv4_is_canonical() -> None:
    found = exporters(source=True).attribute(2056, ip_address("::ffff:10.99.0.13"))
    assert isinstance(found, Attributed) and found.address == ip_address("10.99.0.13")


def test_assignment_wins_over_the_source() -> None:
    found = exporters(source=True).attribute(2055, ip_address("10.99.0.2"))
    assert isinstance(found, Attributed)
    assert (found.device_id, found.method) == (SRX, "netflow-port-assignment")


def test_gateway_is_never_a_source() -> None:
    # 10.99.0.1 is the container's default gateway, even though SW2 holds it.
    assert default_gateways(ROUTE) == {ip_address("10.99.0.1")}
    m = exporters(source=True)
    assert m.attribute(2056, ip_address("10.99.0.1")) == Unattributed("unknown_exporter")


def test_untrusted_sources() -> None:
    m = exporters(source=True, untrusted=("10.99.0.0/28",))
    assert m.attribute(2056, ip_address("10.99.0.13")) == Unattributed("unknown_exporter")


def test_special_ambiguous_and_unknown_sources() -> None:
    m = exporters(source=True)
    for address in ("127.0.0.1", "192.0.2.7", "192.0.2.99"):
        assert m.attribute(2056, ip_address(address)) == Unattributed("unknown_exporter")


def test_assignment_states() -> None:
    m = exporters(
        [
            Assignment(2055, 2055, ip_address("10.99.0.13")),
            Assignment(2056, 2056, ip_address("192.0.2.99")),
            Assignment(2057, 2057, ip_address("192.0.2.7")),
            Assignment(2058, 2058, ip_address("10.99.0.2")),
        ],
        allowed=("10.99.0.8/29",),  # holds 10.99.0.13 only
    )
    assert m.status() == [
        AssignmentStatus(2055, "resolved", SRX),
        AssignmentStatus(2056, "unknown", None),
        AssignmentStatus(2057, "ambiguous", None),
        AssignmentStatus(2058, "out_of_scope", SW1),
    ]
    assert m.attribute(2056, None) == Unattributed("unknown_exporter")
    assert m.attribute(2057, None) == Unattributed("unknown_exporter")
    assert m.attribute(2058, None) == Unattributed("out_of_scope")
    assert (m.assigned(2055), m.assigned(2058), m.assigned(9999)) == (SRX, None, None)


def test_refresh_that_changes_the_scope() -> None:
    assert isinstance(exporters().attribute(2055, None), Attributed)
    narrowed = exporters(allowed=("10.99.0.0/29",))
    assert narrowed.attribute(2055, None) == Unattributed("out_of_scope")


def test_out_of_scope_source() -> None:
    m = exporters(source=True, allowed=("10.99.0.0/29",))
    assert m.attribute(2056, ip_address("10.99.0.13")) == Unattributed("out_of_scope")

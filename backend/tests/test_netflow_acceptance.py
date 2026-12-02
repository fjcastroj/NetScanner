# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Acceptance of NetFlow v5 next to sFlow (add-netflow-v5-input task 4.3)."""

from __future__ import annotations

from ipaddress import ip_address

from netscanner.netflow.attribution import Assignment, ExporterMap
from netscanner.sflow.acceptance import (
    Accepted,
    AcceptedNetFlow,
    Acceptor,
    Dropped,
    build_agent_map,
)
from netscanner.store.traffic import AddressRow

from .sflow_lab import gen, nfgen

SW1, SRX = 1, 3
ROWS = [
    AddressRow(ip_address("10.99.0.2"), SW1, "management", 1),
    AddressRow(ip_address("10.99.0.13"), SRX, "management", 1),
]
GATEWAY = ip_address("203.0.113.254")


def acceptor(*, source: bool = False, rate: int = 500, total: int = 5000) -> Acceptor:
    a = Acceptor(max_bytes=9216, max_rate=total, max_rate_per_agent=rate, now=0.0)
    a.map = build_agent_map(ROWS, ["10.99.0.0/24"], [])
    a.exporters = ExporterMap(
        [Assignment(2055, 2055, ip_address("10.99.0.13"))],
        a.map,
        ROWS,
        source_attribution=source,
        gateways=[GATEWAY],
    )
    return a


NETFLOW = nfgen.sample_datagram()


def test_netflow_on_its_assigned_port() -> None:
    found = acceptor().decide(NETFLOW, 0.0, port=2055, source=GATEWAY)
    assert isinstance(found, AcceptedNetFlow)
    assert (found.device_id, str(found.exporter), found.port, found.method) == (
        SRX,
        "10.99.0.13",
        2055,
        "netflow-port-assignment",
    )
    assert found.evidence["matched"] == {"device_id": SRX, "source": "management", "run_id": 1}


def test_netflow_on_the_sflow_port_when_assigned() -> None:
    a = acceptor()
    a.exporters = ExporterMap([Assignment(6343, 6343, ip_address("10.99.0.13"))], a.map, ROWS)
    assert isinstance(a.decide(NETFLOW, 0.0, port=6343), AcceptedNetFlow)


def test_unassigned_port() -> None:
    assert acceptor().decide(NETFLOW, 0.0, port=2056, source=ip_address("10.99.0.13")) == Dropped(
        "unknown_exporter", "netflow/5", 2056
    )


def test_source_attribution_on_an_unassigned_port() -> None:
    found = acceptor(source=True).decide(NETFLOW, 0.0, port=2056, source=ip_address("10.99.0.13"))
    assert isinstance(found, AcceptedNetFlow) and found.method == "netflow-source-address"
    rewritten = acceptor(source=True).decide(NETFLOW, 0.0, port=2056, source=GATEWAY)
    assert rewritten == Dropped("unknown_exporter", "netflow/5", 2056)


def test_malformed_netflow_is_still_attributed_first() -> None:
    # Attribution reads no byte of the datagram; the decoder decides afterwards.
    found = acceptor().decide(NETFLOW[:-5], 0.0, port=2055)
    assert isinstance(found, AcceptedNetFlow)


def test_flood_on_an_assigned_port() -> None:
    a = acceptor(rate=10, total=100)
    results = [a.decide(NETFLOW, 0.5, port=2055) for _ in range(20)]
    assert results.count(Dropped("rate_limited", "netflow/5", 2055)) == 10
    # sFlow of another agent is still accepted at the same moment.
    assert a.decide(gen.datagram([]), 0.5, port=6343) == Accepted(SW1, ip_address("10.99.0.2"))


def test_sflow_on_a_port_assigned_to_another_device() -> None:
    found = acceptor().decide(gen.datagram([]), 0.0, port=2055)
    assert found == Accepted(SW1, ip_address("10.99.0.2"), mismatch_port=2055)


def test_sflow_of_the_assigned_device() -> None:
    srx = gen.datagram([], agent="10.99.0.13")
    assert acceptor().decide(srx, 0.0, port=2055) == Accepted(SRX, ip_address("10.99.0.13"))


def test_unknown_agent_on_an_assigned_port() -> None:
    other = gen.datagram([], agent="192.0.2.99")
    assert acceptor().decide(other, 0.0, port=2055) == Dropped("unknown_agent")


def test_other_protocols_are_still_dropped() -> None:
    a = acceptor()
    assert a.decide(gen.netflow_v9(0), 0.0, port=2055) == Dropped("other_protocol", "netflow/9")
    assert a.decide(gen.ipfix(2), 0.0, port=2055) == Dropped("other_protocol", "ipfix/10")

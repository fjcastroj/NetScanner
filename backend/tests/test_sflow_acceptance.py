# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Acceptance of sFlow datagrams (add-sflow-analysis task 3.2, D3, D14)."""

from __future__ import annotations

from ipaddress import IPv6Address, ip_address

import pytest

from netscanner.sflow.acceptance import (
    AMBIGUOUS,
    Accepted,
    Acceptor,
    AgentMap,
    Dropped,
    build_agent_map,
)
from netscanner.store.traffic import AddressRow

from .sflow_lab import gen

SW1, SW2 = 1, 2
LINK_LOCAL = str(IPv6Address(0xFE80 << 112 | 1))  # built, not written: never a real address


def row(address: str, device: int, source: str = "address_table", run: int = 1) -> AddressRow:
    return AddressRow(ip_address(address), device, source, run)


LAB_ROWS = [
    row("10.99.0.2", SW1, "management"),
    row("192.0.2.1", SW1),  # a loopback-like agent address outside the scanned ranges
    row("127.0.0.1", SW1),
    row(LINK_LOCAL, SW1),
    row("10.99.0.3", SW2, "management"),
    row("127.0.0.1", SW2),
]
ALLOWED = ["10.99.0.0/24"]


def lab_map(**kwargs: object) -> AgentMap:
    return build_agent_map(LAB_ROWS, kwargs.get("allowed", ALLOWED), kwargs.get("excluded", []))  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("agent", "expected"),
    [
        ("10.99.0.2", SW1),  # the management address
        ("192.0.2.1", SW1),  # from the address table, outside the allowed ranges
        ("::ffff:10.99.0.2", SW1),  # IPv4-mapped
        ("10.99.0.3", SW2),
        ("192.0.2.99", "unknown_agent"),
        ("127.0.0.1", "unknown_agent"),  # held by many devices
        (LINK_LOCAL, "unknown_agent"),
        ("0.0.0.0", "unknown_agent"),
    ],
)
def test_agent_lookup(agent: str, expected: object) -> None:
    assert lab_map().lookup(ip_address(agent)) == expected


def test_address_on_two_devices_in_the_same_run_is_ambiguous() -> None:
    rows = [*LAB_ROWS, row("192.0.2.7", SW1, run=5), row("192.0.2.7", SW2, run=5)]
    m = build_agent_map(rows, ALLOWED, [])
    assert m.owners[ip_address("192.0.2.7")] == AMBIGUOUS
    assert m.lookup(ip_address("192.0.2.7")) == "ambiguous_agent"


def test_address_that_moved_belongs_to_the_latest_run() -> None:
    rows = [*LAB_ROWS, row("192.0.2.8", SW1, run=3), row("192.0.2.8", SW2, run=4)]
    assert build_agent_map(rows, ALLOWED, []).lookup(ip_address("192.0.2.8")) == SW2


def test_scope_is_decided_by_the_management_address() -> None:
    narrowed = lab_map(allowed=["10.99.0.3/32"])
    assert narrowed.lookup(ip_address("10.99.0.2")) == "out_of_scope"
    assert narrowed.lookup(ip_address("192.0.2.1")) == "out_of_scope"
    assert narrowed.lookup(ip_address("10.99.0.3")) == SW2
    excluded = lab_map(excluded=["10.99.0.2/32"])
    assert excluded.lookup(ip_address("192.0.2.1")) == "out_of_scope"
    assert lab_map(allowed=[]).lookup(ip_address("10.99.0.3")) == "out_of_scope"


def acceptor(now: float = 0.0, **kwargs: float) -> Acceptor:
    a = Acceptor(
        max_bytes=int(kwargs.get("max_bytes", 9216)),
        max_rate=kwargs.get("max_rate", 5000),
        max_rate_per_agent=kwargs.get("max_rate_per_agent", 500),
        now=now,
    )
    a.map = lab_map()
    return a


def sflow(agent: str = gen.AGENT) -> bytes:
    return gen.datagram([], agent=agent)


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (sflow(), Accepted(SW1, ip_address(gen.AGENT))),
        (sflow("192.0.2.1"), Accepted(SW1, ip_address("192.0.2.1"))),
        (sflow("192.0.2.99"), Dropped("unknown_agent")),
        (gen.netflow_v9(0), Dropped("other_protocol", "netflow/9")),
        # add-netflow-v5-input: NetFlow v5 is no longer another protocol; with no port
        # assignment its exporter is unknown (approved expectation change).
        (gen.netflow_v5(1), Dropped("unknown_exporter", "netflow/5")),
        (gen.ipfix(2), Dropped("other_protocol", "ipfix/10")),
        (gen.sflow_other_version(4), Dropped("other_protocol", "sflow/4")),
        (b"NETSCANNER-TEST", Dropped("other_protocol", "unknown")),
        (b"\0\0\0\x05", Dropped("malformed")),
        (gen.u32(5) + gen.u32(1) + b"\x0a", Dropped("malformed")),  # agent address cut
        (sflow() + bytes(9216), Dropped("too_large")),
    ],
)
def test_every_reason(data: bytes, expected: object) -> None:
    assert acceptor().decide(data, 0.0) == expected


def test_total_rate() -> None:
    a = acceptor(max_rate=10, max_rate_per_agent=10)
    results = [a.decide(sflow(), 0.0) for _ in range(12)]
    assert results.count(Dropped("rate_limited")) == 2
    assert a.decide(sflow(), 1.0) == Accepted(SW1, ip_address(gen.AGENT))  # a second later


def test_agent_rate_is_per_agent_whatever_the_source() -> None:
    """Every agent arrives from one rewritten source address; the limit is per agent."""
    a = acceptor(max_rate=1000, max_rate_per_agent=5)
    flood = [a.decide(sflow(gen.AGENT), 0.0) for _ in range(10)]
    assert flood.count(Dropped("rate_limited")) == 5
    assert a.decide(sflow("10.99.0.3"), 0.0) == Accepted(SW2, ip_address("10.99.0.3"))

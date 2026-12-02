# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow v5 decoder with datagrams of the lab builder (add-netflow-v5-input 3.1, 3.2)."""

from __future__ import annotations

import random
import struct
from dataclasses import fields, replace
from ipaddress import ip_address

import pytest

from netscanner.netflow.decode import Datagram, Record, decode
from netscanner.sflow.decode import DecodeError

from .sflow_lab import nfgen

FLOWS = list(nfgen.SAMPLE_FLOWS)


def decoded(data: bytes) -> Datagram:
    d = decode(data)
    assert isinstance(d, Datagram), d
    return d


# --- the builder (task 3.1) ---------------------------------------------------------


def test_builder_layout() -> None:
    data = nfgen.sample_datagram()
    assert len(data) == 24 + 48 * 3
    assert struct.unpack_from("!HH", data) == (5, 3)
    assert nfgen.RECORD.size == 48 and nfgen.HEADER.size == 24
    assert nfgen.sampling_field(1, 100) == 0x4064
    assert nfgen.sampling_field(3, 0x3FFF) == 0xFFFF


def test_builder_count_and_wraps() -> None:
    data = nfgen.datagram(FLOWS[:1], uptime_ms=2**32 + 5, unix_secs=1, sequence=2**32 + 7, count=4)
    assert struct.unpack_from("!HHI", data) == (5, 4, 5)
    assert struct.unpack_from("!I", data, 16) == (7,)


# --- the decoder (task 3.2) --------------------------------------------------------


def test_valid_datagram() -> None:
    d = decoded(
        nfgen.sample_datagram(
            unix_nsecs=500, engine_type=1, engine_id=7, mode=1, interval=100, sequence=42
        )
    )
    h = d.header
    assert (h.count, h.sys_uptime, h.unix_secs, h.unix_nsecs, h.flow_sequence) == (
        3,
        10_000,
        1_700_000_000,
        500,
        42,
    )
    assert (h.engine_type, h.engine_id, h.sampling_mode, h.sampling_interval) == (1, 7, 1, 100)
    tcp, udp, icmp = d.records
    assert tcp == Record(
        ip_address("192.0.2.10"),
        ip_address("198.51.100.20"),
        1,
        2,
        10,
        8000,
        1000,
        9000,
        51000,
        443,
        6,
    )
    assert (udp.protocol, udp.dst_port, udp.first, udp.last) == (17, 53, 2000, 2000)
    assert (icmp.protocol, icmp.dst_port, str(icmp.dst)) == (1, 0x0800, "203.0.113.1")
    assert not d.skipped


def test_fields_never_kept() -> None:
    flow = replace(
        FLOWS[0],
        nexthop="192.0.2.254",
        tcp_flags=0x3F,
        tos=0xB8,
        src_as=64500,
        dst_as=64501,
        src_mask=24,
        dst_mask=16,
    )
    d = decoded(nfgen.datagram([flow], uptime_ms=10_000, unix_secs=1, sequence=1))
    names = {f.name for f in fields(Record)}
    assert not names & {"nexthop", "tcp_flags", "tos", "src_as", "dst_as", "src_mask", "dst_mask"}
    assert "192.0.2.254" not in repr(d)
    assert (
        d.records[0]
        == decoded(nfgen.datagram(FLOWS[:1], uptime_ms=1, unix_secs=1, sequence=1)).records[0]
    )


@pytest.mark.parametrize(
    ("data", "where"),
    [
        (nfgen.sample_datagram()[: 24 + 48 * 2 + 24], "length"),  # four and a half of five
        (nfgen.sample_datagram()[:-1], "length"),
        (nfgen.sample_datagram() + b"\0", "length"),  # trailing bytes
        (nfgen.sample_datagram(count=2), "length"),  # declares 2, holds 3
        (nfgen.sample_datagram(count=5), "length"),
        (nfgen.datagram([], uptime_ms=1, unix_secs=1, sequence=1), "count"),
        (nfgen.datagram(FLOWS * 11, uptime_ms=1, unix_secs=1, sequence=1), "count"),  # 33
        (nfgen.datagram(FLOWS[:1] * 31, uptime_ms=1, unix_secs=1, sequence=1), "count"),
        (nfgen.sample_datagram()[:23], "header"),
        (b"", "header"),
        (struct.pack("!H", 9) + nfgen.sample_datagram()[2:], "version"),
    ],
)
def test_malformed_datagrams(data: bytes, where: str) -> None:
    assert decode(data) == DecodeError("malformed", where)


def test_thirty_records_is_the_limit() -> None:
    d = decoded(nfgen.datagram(FLOWS[:1] * 30, uptime_ms=1, unix_secs=1, sequence=1))
    assert len(d.records) == 30


def test_records_with_impossible_values_are_skipped() -> None:
    zero = replace(FLOWS[0], packets=0, octets=0)
    short = replace(FLOWS[0], packets=10, octets=199)  # fewer than 20 octets per packet
    edge = replace(FLOWS[0], packets=10, octets=200)
    d = decoded(nfgen.datagram([zero, FLOWS[1], short, edge], uptime_ms=1, unix_secs=1, sequence=1))
    assert [r.octets for r in d.records] == [150, 200]
    assert d.skipped == {"zero_packets": 1, "short_octets": 1}


def test_last_before_first_is_kept() -> None:
    # Its counts are still the device's; timing places it (design D8).
    backwards = replace(FLOWS[0], first_ms=9000, last_ms=1000)
    d = decoded(nfgen.datagram([backwards], uptime_ms=10_000, unix_secs=1, sequence=1))
    assert (d.records[0].first, d.records[0].last) == (9000, 1000)


def test_extreme_field_values() -> None:
    big = replace(
        FLOWS[0],
        input=65535,
        output=0,
        packets=200_000_000,
        octets=2**32 - 1,
        first_ms=2**32 - 1,
        last_ms=0,
        src_port=65535,
        dst_port=0,
        protocol=255,
    )
    (r,) = decoded(
        nfgen.datagram([big], uptime_ms=2**32 - 1, unix_secs=2**32 - 1, sequence=2**32 - 1)
    ).records
    assert (r.input, r.output, r.packets, r.octets) == (65535, 0, 200_000_000, 2**32 - 1)
    assert (r.first, r.last, r.src_port, r.dst_port, r.protocol) == (2**32 - 1, 0, 65535, 0, 255)


def test_fuzz_never_raises() -> None:
    rng = random.Random(20261202)
    base = nfgen.sample_datagram()
    for _ in range(3000):
        data = bytearray(base)
        action = rng.random()
        if action < 0.3:
            data = data[: rng.randrange(len(data) + 1)]
        elif action < 0.6:
            for _ in range(rng.randrange(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
        elif action < 0.8:
            data = bytearray(rng.randbytes(rng.randrange(0, 1600)))
            data[0:2] = b"\x00\x05"[: len(data)]
        else:
            struct.pack_into("!H", data, 2, rng.randrange(65536))
        result = decode(bytes(data))
        assert isinstance(result, Datagram | DecodeError)

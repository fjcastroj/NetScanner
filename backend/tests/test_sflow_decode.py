# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""sFlow v5 decoder (add-sflow-analysis D4, sflow-receiver spec)."""

from __future__ import annotations

import ipaddress
import random
import struct

import pytest

from netscanner.sflow.decode import Datagram, DecodeError, Port, decode, peek_agent

from .sflow_lab import gen

V4 = ipaddress.IPv4Address
V6 = ipaddress.IPv6Address


def ok(data: bytes) -> Datagram:
    result = decode(data)
    assert isinstance(result, Datagram), result
    return result


def bad(data: bytes) -> DecodeError:
    result = decode(data)
    assert isinstance(result, DecodeError), result
    assert result.reason == "malformed"
    return result


def flow(frame: bytes, frame_length: int | None = None, **kwargs: object) -> bytes:
    rec = gen.raw_header(frame, frame_length or len(frame) + gen.FCS)
    return gen.flow_sample(seq=1, rate=100, pool=100, records=[rec], **kwargs)  # type: ignore[arg-type]


def frame(packet: bytes, ethertype: int = 0x0800, vlans: tuple[int, ...] = ()) -> bytes:
    return gen.ethernet(gen.mac(1, 1), gen.mac(0, 1), ethertype, packet, vlans)


# --- Valid datagrams ---------------------------------------------------------


def test_lab_flow_datagram() -> None:
    timeline = gen.Timeline()
    emissions = timeline.interval_emissions(0)
    flows = [e for e in emissions if ok(e.payload).flow_samples]
    d = ok(flows[0].payload)
    assert d.agent == V4(gen.AGENT)
    assert len(d.flow_samples) == gen.SAMPLES_PER_DATAGRAM
    assert [s.sampling_rate for s in d.flow_samples] == [256, 1024] * 3
    first = d.flow_samples[0]
    assert first.input == Port("ifindex", gen.IF_IN)
    assert first.output == Port("ifindex", gen.IF_OUT)
    assert first.source_index == gen.IF_IN
    assert first.frame_length == 1518
    assert first.packet is not None
    assert (first.packet.src, first.packet.dst) == (V4("192.0.2.10"), V4("198.51.100.20"))
    assert (first.packet.ip_protocol, first.packet.src_port, first.packet.dst_port) == (
        6,
        51000,
        443,
    )
    assert d.skipped == {}


def test_lab_counter_datagram() -> None:
    emissions = gen.Timeline().interval_emissions(0)
    d = ok(emissions[0].payload)  # the counter samples at offset 0
    assert [c.source_index for c in d.counter_samples] == [gen.IF_IN, gen.IF_OUT]
    counters = d.counter_samples[0].counters
    assert counters is not None
    assert (counters.if_index, counters.if_speed, counters.in_octets) == (gen.IF_IN, 10**9, 0)


def test_counters_grow_with_the_sampled_traffic() -> None:
    timeline = gen.Timeline()
    emissions = timeline.interval_emissions(0) + timeline.interval_emissions(1)
    first_of_next = next(
        ok(e.payload)
        for e in emissions
        if e.offset == gen.INTERVAL and ok(e.payload).counter_samples
    )
    counters = first_of_next.counter_samples[0].counters
    assert counters is not None
    assert counters.in_octets == gen.expected_interval(0).in_bytes


def test_ipv6_agent_ipv6_frame_with_extension_header_and_udp() -> None:
    packet = gen.ipv6(
        "2001:db8::10", "2001:db8::20", 17, gen.udp(40000, 53, b"x" * 10), extensions=(0, 60)
    )
    d = ok(gen.datagram([flow(frame(packet, 0x86DD))], agent="2001:db8::2"))
    assert d.agent == V6("2001:db8::2")
    info = d.flow_samples[0].packet
    assert info is not None
    assert (info.src, info.dst) == (V6("2001:db8::10"), V6("2001:db8::20"))
    assert (info.ip_protocol, info.src_port, info.dst_port) == (17, 40000, 53)


def test_two_vlan_tags_and_icmp() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 1, gen.icmp(8, 0))
    d = ok(gen.datagram([flow(frame(packet, vlans=(100, 200)))]))
    info = d.flow_samples[0].packet
    assert info is not None
    assert (info.vlans, info.ip_protocol, info.icmp_type) == ((100, 200), 1, 8)


def test_ipv4_options_use_the_ihl() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 6, gen.tcp(1234, 22), options=b"\x01" * 4)
    info = ok(gen.datagram([flow(frame(packet))])).flow_samples[0].packet
    assert info is not None
    assert (info.src_port, info.dst_port) == (1234, 22)


def test_expanded_formats() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
    samples = [
        flow(frame(packet), expanded=True, inp=("ifindex", 70000), out=("multiple", 3)),
        gen.counter_sample(
            seq=1, if_index=70000, records=[gen.generic_counters(70000, 10, 20)], expanded=True
        ),
    ]
    d = ok(gen.datagram(samples))
    sample = d.flow_samples[0]
    assert (sample.input, sample.output) == (Port("ifindex", 70000), Port("multiple", 3))
    assert d.counter_samples[0].counters is not None
    assert d.counter_samples[0].counters.out_octets == 20


def test_discarded_and_unknown_interfaces() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
    d = ok(gen.datagram([flow(frame(packet), inp=("ifindex", 0), out=("discarded", 5))]))
    sample = d.flow_samples[0]
    assert (sample.input, sample.output) == (Port("unknown", 0), Port("discarded", 5))


def test_datagram_without_samples() -> None:
    d = ok(gen.datagram([]))
    assert (d.flow_samples, d.counter_samples) == ((), ())


def test_peek_agent() -> None:
    assert peek_agent(gen.datagram([], agent="2001:db8::2")) == V6("2001:db8::2")
    assert peek_agent(gen.sflow_other_version(4)) is None
    assert peek_agent(b"\x00\x00\x00\x05") is None


# --- Skipped and counted -----------------------------------------------------


def test_unknown_sample_before_a_flow_sample() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
    unknown = gen.sample(7, b"\0" * 12, enterprise=4413)
    d = ok(gen.datagram([unknown, flow(frame(packet))]))
    assert d.skipped == {"unknown_sample": 1}
    assert len(d.flow_samples) == 1


def test_unknown_record_and_unknown_counter_record() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
    switch = gen.record(1001, b"\0" * 16)
    sample = gen.flow_sample(
        seq=1, rate=10, pool=10, records=[switch, gen.raw_header(frame(packet), 64)]
    )
    ethernet_counters = gen.record(2, b"\0" * 52)
    counters = gen.counter_sample(
        seq=1, if_index=1, records=[ethernet_counters, gen.generic_counters(1, 1, 1)]
    )
    d = ok(gen.datagram([sample, counters]))
    assert d.skipped == {"unknown_record": 2}
    assert d.flow_samples[0].frame_length == 64
    assert d.counter_samples[0].counters is not None


@pytest.mark.parametrize(
    ("sample", "ethertype"),
    [
        # Another header protocol (11, IPv4 without Ethernet): frame length kept.
        ("other_protocol", None),
        # ARP is not IP.
        ("arp", 0x0806),
    ],
)
def test_unparsed_headers(sample: str, ethertype: int | None) -> None:
    if sample == "other_protocol":
        packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
        rec = gen.raw_header(packet, 200, protocol=11)
    else:
        rec = gen.raw_header(frame(b"\0" * 28, 0x0806), 64)
    d = ok(gen.datagram([gen.flow_sample(seq=1, rate=10, pool=10, records=[rec])]))
    assert d.skipped == {"unparsed_header": 1}
    s = d.flow_samples[0]
    assert s.frame_length in (200, 64)
    assert (s.packet.ethertype if s.packet else None) == ethertype


def test_later_fragment_has_no_ports() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, b"\0" * 16, offset=16)
    d = ok(gen.datagram([flow(frame(packet))]))
    info = d.flow_samples[0].packet
    assert info is not None
    assert (info.ip_protocol, info.src_port) == (17, None)
    assert d.skipped == {"unparsed_header": 1}


def test_header_cut_inside_the_ipv6_extensions() -> None:
    packet = gen.ipv6("2001:db8::1", "2001:db8::2", 6, gen.tcp(1, 2), extensions=(0, 60, 43))
    cut = frame(packet, 0x86DD)[: 14 + 40 + 12]
    rec = gen.raw_header(cut, 200)
    d = ok(gen.datagram([gen.flow_sample(seq=1, rate=10, pool=10, records=[rec])]))
    assert d.skipped == {"unparsed_header": 1}
    assert d.flow_samples[0].packet is not None


# --- Malformed ---------------------------------------------------------------


def lab_bytes() -> bytes:
    return gen.Timeline().interval_emissions(0)[1].payload


def test_truncated_at_every_byte() -> None:
    data = lab_bytes()
    for n in range(len(data)):
        bad(data[:n])


def test_trailing_bytes() -> None:
    bad(lab_bytes() + b"\0\0\0\0")


def test_sample_length_beyond_the_end() -> None:
    data = bytearray(gen.datagram([gen.sample(1, b"\0" * 8)]))
    struct.pack_into("!I", data, len(data) - 12, 400)
    assert bad(bytes(data)).where == "sample_length"


def test_record_length_beyond_the_sample() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
    rec = bytearray(gen.raw_header(frame(packet), 64))
    struct.pack_into("!I", rec, 4, len(rec) + 100)
    sample = gen.flow_sample(seq=1, rate=10, pool=10, records=[bytes(rec)])
    bad(gen.datagram([sample]))


def test_header_length_beyond_the_record() -> None:
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
    rec = bytearray(gen.raw_header(frame(packet), 64))
    struct.pack_into("!I", rec, 20, 4000)  # the opaque header length
    bad(gen.datagram([gen.flow_sample(seq=1, rate=10, pool=10, records=[bytes(rec)])]))


def test_generic_counters_of_the_wrong_length() -> None:
    rec = gen.record(1, gen.generic_counters(1, 1, 1)[8:-4])
    bad(gen.datagram([gen.counter_sample(seq=1, if_index=1, records=[rec])]))


def test_counts_that_cannot_fit() -> None:
    data = bytearray(gen.datagram([]))
    struct.pack_into("!I", data, len(data) - 4, 0xFFFFFFFF)
    assert bad(bytes(data)).where == "sample_count"
    sample = gen.flow_sample(seq=1, rate=1, pool=1, records=[])
    sample = sample[:-4] + struct.pack("!I", 1_000_000)
    assert bad(gen.datagram([sample])).where == "record_count"


@pytest.mark.parametrize(
    "packet",
    [
        b"\0" * 10,  # Ethernet header cut
        gen.ethernet(gen.mac(1, 1), gen.mac(0, 1), 0x0800, b"\x45" + b"\0" * 10),  # IPv4 cut
        gen.ethernet(gen.mac(1, 1), gen.mac(0, 1), 0x0800, b"\x46" + b"\0" * 19),  # IHL beyond
        gen.ethernet(gen.mac(1, 1), gen.mac(0, 1), 0x86DD, b"\x60" + b"\0" * 20),  # IPv6 cut
    ],
)
def test_header_shorter_than_its_protocol(packet: bytes) -> None:
    rec = gen.raw_header(packet, 64)
    bad(gen.datagram([gen.flow_sample(seq=1, rate=1, pool=1, records=[rec])]))


def test_zero_sampling_rate() -> None:
    assert bad(gen.datagram([gen.flow_sample(seq=1, rate=0, pool=0, records=[])])).where == (
        "sampling_rate"
    )


def test_other_version_and_address_type() -> None:
    bad(gen.sflow_other_version(4))
    bad(struct.pack("!II", 5, 3) + bytes(16))


def test_fuzz_never_raises() -> None:
    rng = random.Random(20261130)
    seeds = [e.payload for e in gen.Timeline().interval_emissions(0)[:4]]
    for _ in range(3000):
        data = bytearray(rng.choice(seeds))
        for _ in range(rng.randint(1, 8)):
            action = rng.random()
            pos = rng.randrange(len(data)) if data else 0
            if action < 0.6 and data:
                data[pos] = rng.randrange(256)
            elif action < 0.8:
                del data[pos : pos + rng.randint(1, 16)]
            else:
                data[pos:pos] = rng.randbytes(rng.randint(1, 16))
        assert isinstance(decode(bytes(data)), Datagram | DecodeError)

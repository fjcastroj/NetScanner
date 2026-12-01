# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The lab's synthetic sFlow generator (add-sflow-analysis D11)."""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from pathlib import Path

from flow_helpers import gen

import check_confidentiality as cc
from netscanner.sflow.decode import Datagram, decode


def decoded(intervals: int, **kwargs: object) -> list[list[Datagram]]:
    timeline = gen.Timeline(**kwargs)  # type: ignore[arg-type]
    out = []
    for k in range(intervals):
        datagrams = []
        for e in timeline.interval_emissions(k):
            d = decode(e.payload)
            assert isinstance(d, Datagram)
            datagrams.append(d)
        out.append(datagrams)
    return out


def test_reproducible() -> None:
    first, second = gen.Timeline(), gen.Timeline()
    a = [e for k in range(3) for e in first.interval_emissions(k)]
    b = [e for k in range(3) for e in second.interval_emissions(k)]
    assert a == b


def test_estimates_of_an_interval_match_the_expected_values() -> None:
    (interval,) = decoded(1)
    exp = gen.expected_interval(0)
    samples = [s for d in interval for s in d.flow_samples]
    assert len(samples) == exp.samples == 42
    assert sum(s.frame_length * s.sampling_rate for s in samples) == exp.in_bytes
    assert sum(s.sampling_rate for s in samples) == exp.frames
    assert {s.sampling_rate for s in samples} == {256, 1024}
    by_sender: defaultdict[str, int] = defaultdict(int)
    for s in samples:
        by_sender[str(s.packet.src)] += s.frame_length * s.sampling_rate
    assert dict(by_sender) == exp.senders
    assert max(exp.senders, key=exp.senders.__getitem__) == "192.0.2.10"
    assert set(exp.protocols) == {"tcp/443", "udp/53", "icmp"}
    variance = sum(s.sampling_rate * (s.sampling_rate - 1) * s.frame_length**2 for s in samples)
    assert variance == exp.variance


def test_spike_after_thirteen_regular_intervals() -> None:
    regular = gen.expected_interval(0)
    assert all(gen.expected_interval(k) == regular for k in range(13))
    spike = gen.expected_interval(13)
    assert spike.senders["192.0.2.10"] > 9 * regular.senders["192.0.2.10"]
    assert gen.expected_interval(14) == regular


def test_counters_follow_the_flow_samples_and_sequences_run_on() -> None:
    intervals = decoded(3)
    datagrams = [d for interval in intervals for d in interval]
    assert [d.sequence for d in datagrams] == list(range(1, len(datagrams) + 1))
    counters = [
        c.counters.in_octets
        for d in datagrams
        for c in d.counter_samples
        if c.counters and c.source_index == gen.IF_IN
    ]
    assert counters == sorted(counters)
    assert len(counters) == 3 * gen.INTERVAL // gen.COUNTER_PERIOD


def test_drop_every_leaves_sequence_gaps() -> None:
    timeline = gen.Timeline(drop_every=3)
    sequences = []
    for e in timeline.interval_emissions(0):
        d = decode(e.payload)
        assert isinstance(d, Datagram)
        sequences.append(d.sequence)
    assert 3 not in sequences and 6 not in sequences
    assert timeline.dropped == len([n for n in range(1, timeline.datagram_seq + 1) if n % 3 == 0])


def test_only_documentation_lab_addresses_and_local_macs() -> None:
    for interval in decoded(1):
        for d in interval:
            assert cc.ipv4_allowed(d.agent)
            for s in d.flow_samples:
                assert s.packet is not None
                for addr in (s.packet.src, s.packet.dst):
                    assert isinstance(addr, ipaddress.IPv4Address)
                    assert cc.ipv4_allowed(addr)
    for f in gen.FLOWS:
        frame = gen.flow_frame(f)
        assert cc.mac_allowed(frame[:6]) and cc.mac_allowed(frame[6:12])
    for addr in (gen.CAPTURE_SRC, gen.CAPTURE_DST):
        assert cc.ipv4_allowed(ipaddress.IPv4Address(addr))
    for addr in (gen.CAPTURE_SRC6, gen.CAPTURE_DST6):
        assert cc.ipv6_allowed(ipaddress.IPv6Address(addr))


def test_generator_passes_the_confidentiality_check() -> None:
    repo = Path(__file__).resolve().parents[2]
    rel = "lab/sflow/generate.py"
    assert cc.scan_file(repo, rel, [], None) == []


def test_pcap_command(tmp_path: Path) -> None:
    out = tmp_path / "lab.pcap"
    assert gen.main(["pcap", str(out), "--intervals", "1"]) == 0
    assert out.read_bytes()[:4] == b"\xd4\xc3\xb2\xa1"

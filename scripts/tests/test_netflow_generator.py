# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The lab's synthetic NetFlow v5 generator (add-netflow-v5-input task 8.1, design D13)."""

from __future__ import annotations

import ipaddress
import struct
import sys
from pathlib import Path

from flow_helpers import REPO

import check_confidentiality as cc

if str(REPO / "lab" / "sflow") not in sys.path:
    sys.path.insert(0, str(REPO / "lab" / "sflow"))

import netflow as nfgen


def header(payload: bytes) -> tuple[int, ...]:
    return nfgen.HEADER.unpack_from(payload)


def test_reproducible() -> None:
    a = [e.payload for k in range(3) for e in nfgen.Timeline().interval_emissions(k)]
    b = [e.payload for k in range(3) for e in nfgen.Timeline().interval_emissions(k)]
    assert a == b


def test_one_datagram_per_interval_with_running_sequences() -> None:
    timeline = nfgen.Timeline()
    emissions = [e for k in range(3) for e in timeline.interval_emissions(k)]
    assert [e.records for e in emissions] == [29, 30, 30]
    sequences = [header(e.payload)[5] for e in emissions]
    assert sequences == [0, 29, 59]
    assert [e.offset for e in emissions] == [55, 115, 175]
    assert all(header(e.payload)[8] == 0 for e in emissions)  # unsampled


def test_sampled_header() -> None:
    (e,) = nfgen.Timeline(sampling=100).interval_emissions(0)
    assert header(e.payload)[8] == nfgen.sampling_field(nfgen.MODE_DETERMINISTIC, 100)


def test_withheld_datagrams() -> None:
    timeline = nfgen.Timeline(drop_every=2)
    sent = [len(timeline.interval_emissions(k)) for k in range(4)]
    assert sent == [1, 0, 1, 0]
    assert timeline.withheld == [1, 3]
    assert timeline.dropped_flows == 60


def test_expected_values_of_an_interval() -> None:
    regular = nfgen.expected_interval(1)
    web = nfgen.WEB_FLOWS * 20_000
    assert regular.counted_bytes == web + 300 + 504
    # Two thirds of the long flow started in interval 0 and one third of interval 1's.
    assert regular.apportioned_bytes == 60_000 + 30_000
    assert nfgen.expected_interval(0).apportioned_bytes == 30_000
    assert max(regular.senders, key=regular.senders.__getitem__) == "192.0.2.10"
    assert set(regular.protocols) == {"tcp/443", "udp/53", "icmp", "tcp/8080"}


def test_spike_after_thirteen_regular_intervals() -> None:
    regular = nfgen.expected_interval(5)
    spike = nfgen.expected_interval(nfgen.SPIKE_AFTER)
    assert spike.senders["192.0.2.10"] == nfgen.SPIKE_FACTOR * regular.senders["192.0.2.10"]
    assert nfgen.expected_interval(nfgen.SPIKE_AFTER + 1) == regular


def test_probe_stream_on_the_second_port() -> None:
    emissions = nfgen.Timeline(probe=True).interval_emissions(0)
    assert [e.port for e in emissions] == [0, 1]
    probe = header(emissions[1].payload)
    assert (probe[1], probe[7]) == (1, nfgen.PROBE_ENGINE)


def test_only_documentation_addresses() -> None:
    for k in range(2):
        for e in nfgen.Timeline(probe=True).interval_emissions(k):
            count = header(e.payload)[1]
            for n in range(count):
                src, dst = struct.unpack_from("!4s4s", e.payload, 24 + 48 * n)
                for raw in (src, dst):
                    assert cc.ipv4_allowed(ipaddress.IPv4Address(raw))
    assert cc.ipv4_allowed(ipaddress.IPv4Address(nfgen.EXPORTER))


def test_generator_passes_the_confidentiality_check() -> None:
    assert cc.scan_file(REPO, "lab/sflow/netflow.py", [], None) == []


def test_pcap_command(tmp_path: Path) -> None:
    out = tmp_path / "netflow.pcap"
    assert nfgen.main(["pcap", str(out), "--intervals", "2", "--sampling", "10"]) == 0
    data = out.read_bytes()
    assert data[:4] == b"\xd4\xc3\xb2\xa1"
    assert len(data) > 24 + 2 * (16 + 14 + 20 + 8 + 24)

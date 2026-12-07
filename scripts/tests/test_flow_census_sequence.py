# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow v5 sequence diagnostic of scripts/flow_census.py (add-netflow-sequence-census).

Group 1: the synthetic NetFlow captures with chosen endpoints, read through
the census's existing lines, and the pcap reader's optional endpoint values.
Every address is a documentation one.
"""

from __future__ import annotations

import ipaddress
import socket
from pathlib import Path

import pytest
from flow_helpers import (
    Sent,
    gen,
    netflow_records,
    netflow_sequence,
    nfgen,
    write,
)

import flow_census
import flow_pcap
import flow_replay

MODULUS = 2**32


def census(capsys: pytest.CaptureFixture[str], *paths: Path) -> dict[str, int]:
    assert flow_census.main([str(p) for p in paths]) == 0
    counts = {}
    for line in capsys.readouterr().out.splitlines():
        label, _, value = line.rpartition(": ")
        counts[label] = int(value)
    return counts


def capture(tmp_path: Path, payloads: list[bytes], name: str = "n.pcap") -> Path:
    return write(tmp_path / name, netflow_records([Sent(p) for p in payloads]))


def sent_capture(path: Path, sent: list[Sent], linktype: int = gen.LINKTYPE_ETHERNET) -> Path:
    """The pcap file header must carry the same link type as the frames."""
    return write(path, netflow_records(sent, linktype=linktype), linktype=linktype)


# --- 1.1 The capture builders, read by the census's existing lines ---------------------


def test_lossless_sequence(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    counts = census(capsys, capture(tmp_path, netflow_sequence([30, 7, 30, 1, 12])))
    assert counts["protocol netflow/5"] == 5
    assert counts["netflow/5 records"] == 80
    assert counts["netflow/5 malformed_datagrams"] == 0
    assert counts["netflow/5 invalid_records"] == 0
    assert (counts["netflow/5 lost_flows"], counts["netflow/5 out_of_order"]) == (0, 0)
    assert counts["netflow/5 exporter_restarts"] == 0


def test_withheld_datagram(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = netflow_sequence([30, 30, 30, 30])
    del payloads[2]
    counts = census(capsys, capture(tmp_path, payloads))
    assert counts["netflow/5 lost_flows"] == 30


def test_per_datagram_advance_shows_as_gaps_behind(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """An exporter that advances by 1 per datagram is behind the expected sequence:
    d runs 1 - count, ..., -1, and the receiver's expected value does not move on an
    out-of-order datagram, so it catches up every count datagrams. The rule sees
    out-of-order datagrams and takes flows back; it never sees count - 1 lost."""
    counts = census(capsys, capture(tmp_path, netflow_sequence([5] * 6, per_datagram=True)))
    assert counts["netflow/5 out_of_order"] == 4  # d = -4, -3, -2, -1, then 0
    assert counts["netflow/5 lost_flows"] == 0  # -20, printed at 0
    assert counts["netflow/5 exporter_restarts"] == 0


def test_sequence_wrap(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = netflow_sequence([30] * 4, start=MODULUS - 45)
    sequences = [int.from_bytes(p[16:20], "big") for p in payloads]
    assert sequences == [MODULUS - 45, MODULUS - 15, 15, 45]
    counts = census(capsys, capture(tmp_path, payloads))
    assert (counts["netflow/5 lost_flows"], counts["netflow/5 exporter_restarts"]) == (0, 0)


def test_uptime_wrap(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = netflow_sequence([30] * 4, uptime_ms=MODULUS - 1500)
    uptimes = [int.from_bytes(p[4:8], "big") for p in payloads]
    assert uptimes == [MODULUS - 1500, MODULUS - 500, 500, 1500]
    counts = census(capsys, capture(tmp_path, payloads))
    assert (counts["netflow/5 lost_flows"], counts["netflow/5 exporter_restarts"]) == (0, 0)


def test_engine_and_sampling_fields(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = netflow_sequence([3] * 2, engine_type=1, engine_id=7, mode=1, interval=100)
    assert payloads[0][20:24] == bytes((1, 7)) + nfgen.sampling_field(1, 100).to_bytes(2, "big")
    counts = census(capsys, capture(tmp_path, payloads))
    assert counts["netflow/5 sampling mode 1 interval 100"] == 2


def test_endpoints_ipv6_and_link_types(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = netflow_sequence([2, 3])
    sent = [Sent(payloads[0], source="2001:db8::70"), Sent(payloads[1], source_port=50999)]
    for linktype in (gen.LINKTYPE_ETHERNET, gen.LINKTYPE_RAW, gen.LINKTYPE_LINUX_SLL2):
        counts = census(capsys, sent_capture(tmp_path / f"e{linktype}.pcap", sent, linktype))
        assert counts["protocol netflow/5"] == 2
        assert counts["netflow/5 records"] == 5


# --- 1.2 Endpoint values from the pcap reader -------------------------------------------


ENDPOINT_CASES = [
    (gen.LINKTYPE_ETHERNET, "192.0.2.71"),
    (gen.LINKTYPE_ETHERNET, "2001:db8::71"),
    (gen.LINKTYPE_RAW, "192.0.2.72"),
    (gen.LINKTYPE_RAW, "2001:db8::72"),
    (gen.LINKTYPE_IPV4, "192.0.2.73"),
    (gen.LINKTYPE_IPV6, "2001:db8::73"),
    (gen.LINKTYPE_LINUX_SLL, "192.0.2.74"),
    (gen.LINKTYPE_LINUX_SLL2, "2001:db8::74"),
]


@pytest.mark.parametrize(("linktype", "source"), ENDPOINT_CASES)
def test_endpoints_on_request(tmp_path: Path, linktype: int, source: str) -> None:
    payload = netflow_sequence([2])[0]
    sent = [Sent(payload, source=source, source_port=50321, destination_port=9996)]
    path = sent_capture(tmp_path / "p.pcap", sent, linktype)
    (record,) = list(flow_pcap.iterate(path, endpoints=True))
    assert record.kind == "udp"
    assert record.payload == payload
    assert record.source == ipaddress.ip_address(source).packed
    assert (record.source_port, record.destination_port) == (50321, 9996)


@pytest.mark.parametrize(("linktype", "source"), ENDPOINT_CASES)
def test_no_endpoints_by_default(tmp_path: Path, linktype: int, source: str) -> None:
    payload = netflow_sequence([2])[0]
    path = sent_capture(tmp_path / "d.pcap", [Sent(payload, source=source)], linktype)
    (record,) = list(flow_pcap.iterate(path))
    assert record.payload == payload
    assert (record.source, record.source_port, record.destination_port) == (None, None, None)


def test_records_without_a_datagram_carry_no_endpoints(tmp_path: Path) -> None:
    payload = netflow_sequence([2])[0]
    frames = [gen.link_frame(f, gen.LINKTYPE_ETHERNET) for f in gen.fragments(payload)]
    frames.append(gen.link_frame(gen.ipv4("192.0.2.75", "198.51.100.60", 6, gen.tcp(1, 2)), 1))
    records = [(i, frame) for i, frame in enumerate(frames)]
    path = write(tmp_path / "f.pcap", records)
    found = list(flow_pcap.iterate(path, endpoints=True))
    assert [r.kind for r in found] == ["fragment", "fragment", "non_udp"]
    assert all(r.source is None and r.source_port is None for r in found)


def test_replay_reads_no_endpoints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    real = flow_pcap.iterate
    seen: list[flow_pcap.Record] = []

    def spy(path: Path, **kwargs: object) -> object:
        assert kwargs.get("endpoints", False) is False
        for record in real(path, **kwargs):  # type: ignore[arg-type]
            seen.append(record)
            yield record

    monkeypatch.setattr(flow_replay.flow_pcap, "iterate", spy)
    path = capture(tmp_path, netflow_sequence([2, 2, 2]))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        target = f"127.0.0.1:{sock.getsockname()[1]}"
        assert flow_replay.main(["--target", target, "--speed", "1000", str(path)]) == 0
    assert len(seen) == 3
    assert all(r.source is None and r.source_port is None for r in seen)

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""scripts/flow_census.py and flow_pcap.py with synthetic pcaps (D15)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from flow_helpers import BASE_NS, LINE, gen, identifying_tokens, udp_records, write

import flow_census
from netscanner.sflow import classify as service_classify


def lab_payloads(n: int = 3) -> list[bytes]:
    return [e.payload for e in gen.Timeline().interval_emissions(0)[:n]]


def run(capsys: pytest.CaptureFixture[str], *paths: Path) -> tuple[int, dict[str, int], str]:
    code = flow_census.main([str(p) for p in paths])
    out, err = capsys.readouterr()
    out = out.split("netflow/5 sequence", 1)[0]  # the lines before the sequence diagnostic
    counts = {}
    for line in out.splitlines():
        label, _, value = line.rpartition(": ")
        counts[label] = int(value)
    return code, counts, out + err


MIXED = [*lab_payloads(), gen.netflow_v5(2), gen.netflow_v9(0), gen.ipfix(2)]


def test_mixed_protocols(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, counts, _ = run(capsys, write(tmp_path / "m.pcap", udp_records(MIXED)))
    assert code == 0
    assert counts["udp_datagrams"] == 6
    assert counts["protocol sflow/5"] == 3
    assert counts["protocol netflow/5"] == counts["protocol netflow/9"] == 1
    assert counts["protocol ipfix/10"] == 1
    # The lab's first three datagrams: counter samples at 0 s, then two of flow samples.
    assert counts["sflow/5 counter_samples"] == 2
    assert counts["sflow/5 flow_samples"] == 2 * gen.SAMPLES_PER_DATAGRAM
    assert counts["sflow/5 malformed_datagrams"] == 0


def test_fixed_output_format(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _, counts, out = run(capsys, write(tmp_path / "m.pcap", udp_records(MIXED)))
    assert all(LINE.fullmatch(line) for line in out.splitlines())
    # add-netflow-v5-input (approved change): the NetFlow v5 lines follow, with one
    # line per sampling mode and interval seen (the lab header has mode 0, interval 0).
    expected = (
        ["files", *flow_census.RECORD_FIELDS]
        + [f"protocol {label}" for label in flow_census.LABELS]
        + [f"sflow/5 {name}" for name in flow_census.SFLOW_FIELDS]
        + [f"netflow/5 {name}" for name in flow_census.NETFLOW_FIELDS]
        + ["netflow/5 sampling mode 0 interval 0", "netflow/5 sampling other"]
    )
    assert list(counts) == expected


def test_nothing_identifying(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = [*MIXED, b"NETSCANNER-TEST"]
    _, _, out = run(capsys, write(tmp_path / "m.pcap", udp_records(payloads)))
    for token in identifying_tokens(payloads):
        assert token not in out


@pytest.mark.parametrize("linktype", gen.LINKTYPES)
@pytest.mark.parametrize("big_endian", [False, True])
@pytest.mark.parametrize("nanoseconds", [False, True])
def test_link_types_byte_orders_and_resolutions(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    linktype: int,
    big_endian: bool,
    nanoseconds: bool,
) -> None:
    ipv6 = linktype == gen.LINKTYPE_IPV6
    records = udp_records(MIXED, linktype=linktype, ipv6=ipv6)
    path = write(
        tmp_path / "l.pcap",
        records,
        linktype=linktype,
        big_endian=big_endian,
        nanoseconds=nanoseconds,
    )
    code, counts, _ = run(capsys, path)
    assert code == 0
    assert (counts["udp_datagrams"], counts["protocol sflow/5"], counts["non_udp_packets"]) == (
        6,
        3,
        0,
    )


def test_vlan_tagged_ethernet(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ip = gen.udp_ip(lab_payloads(1)[0])
    frame = gen.ethernet(gen.mac(2, 1), gen.mac(2, 2), 0x0800, ip, vlans=(10, 20))
    _, counts, _ = run(capsys, write(tmp_path / "v.pcap", [(BASE_NS, frame)]))
    assert counts["protocol sflow/5"] == 1


def test_other_versions_and_unknown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = [gen.sflow_other_version(4), gen.sflow_other_version(2), b"NETSCANNER-TEST"]
    _, counts, _ = run(capsys, write(tmp_path / "o.pcap", udp_records(payloads)))
    assert counts["protocol sflow/4"] == counts["protocol sflow/2"] == 1
    assert counts["protocol unknown"] == 1


def test_malformed_and_truncated_input(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    flow_datagram = lab_payloads(2)[1]
    cut = flow_datagram[: len(flow_datagram) - 30]  # inside the last sample
    tcp = gen.link_frame(gen.ipv4(gen.CAPTURE_SRC, gen.CAPTURE_DST, 6, gen.tcp(1, 2)), 1)
    records = [*udp_records([cut, flow_datagram]), (BASE_NS, tcp)]
    path = write(tmp_path / "t.pcap", records, snapped={1: 60}, truncate_last=5)
    code, counts, _ = run(capsys, path)
    assert code == 0
    assert counts["sflow/5 malformed_datagrams"] == 1
    assert counts["truncated_records"] == 2  # the snapped record and the cut file
    assert counts["packets"] == 3


def test_non_udp_packet(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    tcp = gen.link_frame(gen.ipv4(gen.CAPTURE_SRC, gen.CAPTURE_DST, 6, gen.tcp(1, 2)), 1)
    arp = gen.ethernet(gen.mac(2, 1), gen.mac(2, 2), 0x0806, bytes(28))
    _, counts, _ = run(capsys, write(tmp_path / "n.pcap", [(BASE_NS, tcp), (BASE_NS, arp)]))
    assert counts["non_udp_packets"] == 2


@pytest.mark.parametrize("ipv6", [False, True])
def test_fragmented_datagram(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], ipv6: bool
) -> None:
    parts = gen.fragments(lab_payloads(2)[1], ipv6_transport=ipv6)
    records = [(BASE_NS + n, gen.link_frame(p, 1)) for n, p in enumerate(parts)]
    _, counts, _ = run(capsys, write(tmp_path / "f.pcap", records))
    assert counts["ip_fragments"] == 2
    assert counts["udp_datagrams"] == 0


def test_two_files_add_up(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a = write(tmp_path / "a.pcap", udp_records(MIXED))
    b = write(tmp_path / "b.pcap", udp_records(MIXED[:1]))
    _, counts, _ = run(capsys, a, b)
    assert (counts["files"], counts["udp_datagrams"]) == (2, 7)


@pytest.mark.parametrize(
    "content", [gen.pcapng_header(), b"this is not a capture at all, NETSCANNER", b""]
)
def test_unsupported_files(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: bytes
) -> None:
    path = tmp_path / "x.bin"
    path.write_bytes(content)
    code, counts, out = run(capsys, path)
    assert code == 2
    assert counts == {}
    assert "NETSCANNER" not in out


def test_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, _, out = run(capsys, tmp_path / "missing.pcap")
    assert code == 2
    assert "missing" not in out


AGREEMENT = [
    *lab_payloads(5),
    gen.datagram([], agent="2001:db8::2"),
    gen.sflow_other_version(4),
    gen.sflow_other_version(2),
    gen.netflow_v5(1),
    gen.netflow_v5(2, length=200),
    # add-netflow-v5-input task 3.3: incoherent NetFlow v5, recognised alike by both
    gen.netflow_v5(2, length=24 + 48 * 2 + 1),
    gen.netflow_v5(2, length=24 + 48),
    struct.pack("!HH", 5, 0) + bytes(20),
    struct.pack("!HH", 5, 31) + bytes(20 + 48 * 31),
    struct.pack("!HH", 5, 1) + bytes(19),
    gen.netflow_v9(0),
    gen.netflow_v9(2),
    gen.ipfix(2),
    gen.ipfix(2, length=999),
    gen.ipfix(4),
    struct.pack("!II", 5, 3) + bytes(16),
    b"NETSCANNER-TEST",
    b"",
    b"\x00",
]


def test_census_and_receiver_classify_alike() -> None:
    for data in AGREEMENT:
        assert flow_census.classify(data) == service_classify.classify(data)
    assert flow_census.LABELS == service_classify.LABELS

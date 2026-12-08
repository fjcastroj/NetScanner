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

import hashlib
import ipaddress
import re
import socket
from pathlib import Path

import pytest
from flow_helpers import (
    LINE,
    Sent,
    gen,
    identifying_tokens,
    netflow_records,
    netflow_sequence,
    nfgen,
    udp_records,
    write,
)

import flow_census
import flow_pcap
import flow_replay

MODULUS = 2**32


def census(capsys: pytest.CaptureFixture[str], *paths: Path) -> dict[str, int]:
    assert flow_census.main([str(p) for p in paths]) == 0
    counts = {}
    for line in capsys.readouterr().out.split(flow_census.SECTION, 1)[0].splitlines():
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


# --- 2. Sequence flows, counts and joint backward jumps ---------------------------------


def files(tmp_path: Path, *captures: list[Sent]) -> list[flow_census.FileSequences]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    paths = [write(tmp_path / f"s{n}.pcap", netflow_records(c)) for n, c in enumerate(captures)]
    _, _, sequences = flow_census.census(paths)
    return sequences


def one_flow(tmp_path: Path, payloads: list[bytes]) -> flow_census.FlowSequence:
    (found,) = files(tmp_path, [Sent(p) for p in payloads])
    (flow,) = found.flows
    return flow


def anomalies(flow: flow_census.FlowSequence) -> dict[str, int]:
    return {name: flow.anomalies[name] for name in flow_census.ANOMALIES if flow.anomalies[name]}


def test_one_sequence_without_losses(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([30] * 40))
    assert (flow.number, flow.datagrams, flow.records) == (1, 40, 1200)
    assert flow.gaps == {"first": 1, "zero": 39}
    assert (flow.current.lost, flow.current.out_of_order, flow.current.restarts) == (0, 0, 0)
    assert anomalies(flow) == {}


def test_several_exporters_and_ports(tmp_path: Path) -> None:
    a, b = netflow_sequence([2] * 3), netflow_sequence([3] * 2)
    c = netflow_sequence([4] * 2, engine_id=0)
    capture = [
        Sent(a[0], source="192.0.2.81"),
        Sent(b[0], source="198.51.100.82"),
        Sent(a[1], source="192.0.2.81"),
        Sent(c[0], source="192.0.2.81", destination_port=9995),
        Sent(b[1], source="198.51.100.82"),
        Sent(a[2], source="192.0.2.81"),
        Sent(c[1], source="192.0.2.81", destination_port=9995),
    ]
    (found,) = files(tmp_path, capture)
    assert [(f.number, f.datagrams, f.records) for f in found.flows] == [
        (1, 3, 6),
        (2, 2, 6),
        (3, 2, 8),
    ]
    assert all(f.current.lost == 0 and f.gaps["zero"] == f.datagrams - 1 for f in found.flows)


def test_engine_values_separate_flows(tmp_path: Path) -> None:
    a = netflow_sequence([2] * 3, engine_type=1, engine_id=1)
    b = netflow_sequence([2] * 3, engine_type=1, engine_id=2, start=5000)
    (found,) = files(tmp_path, [Sent(p) for pair in zip(a, b, strict=True) for p in pair])
    assert [f.datagrams for f in found.flows] == [3, 3]
    assert all(f.current.lost == 0 for f in found.flows)


def test_two_independent_files(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 10)
    first, second = files(
        tmp_path, [Sent(p) for p in payloads[:4]], [Sent(p) for p in payloads[6:]]
    )
    for found, n in ((first, 4), (second, 4)):
        (flow,) = found.flows
        assert (flow.number, flow.datagrams) == (1, n)
        assert flow.gaps == {"first": 1, "zero": n - 1}  # no gap across the files
        assert flow.current.lost == 0


def test_malformed_datagrams_take_no_part(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 3)
    flow = one_flow(tmp_path, [payloads[0], payloads[1][:-10], payloads[2]])
    assert (flow.datagrams, flow.records) == (2, 60)
    assert flow.current.lost == 30  # the malformed one is not seen


def test_flows_beyond_the_tracked_bound(tmp_path: Path) -> None:
    payload = netflow_sequence([1])[0]
    n = flow_census.MAX_TRACKED_FLOWS + 2
    capture = [Sent(payload, destination_port=1000 + i) for i in range(n)]
    capture.append(Sent(payload, destination_port=1000))  # a tracked flow again
    (found,) = files(tmp_path, capture)
    assert len(found.flows) == flow_census.MAX_TRACKED_FLOWS
    assert (found.untracked_datagrams, found.untracked_records) == (2, 2)
    assert found.flow_limit_reached
    assert found.flows[0].datagrams == 2


def test_withheld_datagram_counts(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 6)
    del payloads[3]
    flow = one_flow(tmp_path, payloads)
    assert flow.current.lost == 30
    assert flow.gaps == {"first": 1, "zero": 3, "ahead_1_30": 1}
    assert anomalies(flow) == {}


def test_duplicates_and_reused_sequences(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 6)
    other = netflow_sequence([30] * 6, engine_type=0, uptime_ms=nfgen.UPTIME0 + 7)[2]
    assert other[16:20] == payloads[2][16:20] and other != payloads[2]  # same sequence
    capture = [*payloads[:3], payloads[1], payloads[2], other, *payloads[3:]]
    flow = one_flow(tmp_path, capture)
    assert flow.anomalies["duplicates"] == 2
    assert flow.anomalies["sequence_reused"] == 1
    assert flow.anomalies["late"] == 0  # repeats are not late datagrams
    assert flow.current.out_of_order == 3  # the receiver's rule keeps repeats


def test_out_of_order_datagram(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 6)
    payloads[2], payloads[3] = payloads[3], payloads[2]
    flow = one_flow(tmp_path, payloads)
    assert anomalies(flow) == {"late": 1, "uptime_back": 1}
    assert flow.gaps["ahead_1_30"] == 1 and flow.gaps["behind_31_10000"] == 1
    assert (flow.current.lost, flow.current.out_of_order) == (0, 1)


def test_variable_records_per_datagram(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([1, 30, 7, 2, 30, 13, 5]))
    assert flow.records == 88
    assert flow.gaps == {"first": 1, "zero": 6}
    assert flow.current.lost == 0


def test_sequence_wrap_counts(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([30] * 6, start=MODULUS - 75))
    assert anomalies(flow) == {"sequence_wrap": 1}
    assert flow.gaps == {"first": 1, "zero": 5}


def test_uptime_wrap_counts(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([30] * 6, uptime_ms=MODULUS - 2500))
    assert anomalies(flow) == {"uptime_wrap": 1}
    assert flow.current.restarts == 0


def test_current_rule_agrees_with_the_receiver(tmp_path: Path) -> None:
    from netscanner.netflow.decode import Datagram, decode
    from netscanner.netflow.sequence import SequenceTracker

    before = netflow_sequence([30, 12, 30, 30, 5, 30, 30, 30])
    after = netflow_sequence([30] * 5, start=7, uptime_ms=20_000)  # a restart
    stream = [before[0], before[2], before[1], before[4], before[5], before[5], *before[7:], *after]
    flow = one_flow(tmp_path, stream)
    tracker, lost, late, restarts = SequenceTracker(), 0, 0, 0
    for data in stream:
        h = decode(data)
        assert isinstance(h, Datagram)
        outcome = tracker.observe(
            (1, 2055, 0, 0), h.header.flow_sequence, h.header.count, h.header.sys_uptime
        )
        lost, late, restarts = (
            lost + outcome.lost,
            late + outcome.out_of_order,
            restarts + outcome.restart,
        )
    assert (flow.current.lost, flow.current.out_of_order, flow.current.restarts) == (
        lost,
        late,
        restarts,
    )
    assert restarts == 1


def test_restart_confirmed_by_the_following_datagrams(tmp_path: Path) -> None:
    before = netflow_sequence([30] * 25, start=500_000)
    after = netflow_sequence([30] * 5, start=0, uptime_ms=5_000)
    flow = one_flow(tmp_path, before + after)
    assert anomalies(flow) == {"restarts": 1, "uptime_back": 1, "uptime_back_over_60s": 1}
    assert flow.current.lost == 0


def test_very_late_datagram_looks_like_a_restart(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 1200, uptime_step_ms=1000)
    stream = [*payloads[1000:1100], payloads[100], *payloads[1100:1104]]
    flow = one_flow(tmp_path, stream)
    assert flow.anomalies["late"] == 1
    assert flow.anomalies["restarts"] == 0
    assert flow.anomalies["restarts_ambiguous"] == 0


def test_joint_backward_jump_at_the_end_is_ambiguous(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 1200)
    flow = one_flow(tmp_path, [*payloads[1000:1030], payloads[10]])
    assert flow.anomalies["restarts_ambiguous"] == 1
    assert flow.anomalies["restarts"] == 0
    assert flow.anomalies["late"] == 0


def test_joint_backward_jump_followed_by_neither(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 1200)
    stream = [*payloads[1000:1030], payloads[10], payloads[500], payloads[1031]]
    flow = one_flow(tmp_path, stream)
    assert flow.anomalies["restarts_ambiguous"] == 1
    assert flow.anomalies["restarts"] == 0


def test_restart_followed_by_a_lost_datagram_of_30_records(tmp_path: Path) -> None:
    before = netflow_sequence([30] * 25, start=500_000)
    after = netflow_sequence([30] * 6, start=0, uptime_ms=5_000)
    flow = one_flow(tmp_path, [*before, after[0], *after[2:]])  # after[1] lost
    assert flow.anomalies["restarts"] == 1
    assert flow.anomalies["restarts_ambiguous"] == 0
    assert flow.current.lost == 30


def test_two_lost_datagrams_after_a_restart_are_beyond_the_margin(tmp_path: Path) -> None:
    before = netflow_sequence([30] * 25, start=500_000)
    after = netflow_sequence([30] * 7, start=0, uptime_ms=5_000)
    flow = one_flow(tmp_path, [*before, after[0], *after[3:]])  # d = 60 > 30
    assert flow.anomalies["restarts_ambiguous"] == 1


def dg(sequence: int, count: int = 30, uptime: int = 1_000_000) -> flow_census.Datagram:
    return flow_census.Datagram(sequence, count, uptime, 1, 0, 0, b"\0" * 8)


def test_resolution_compatible_with_both_is_ambiguous() -> None:
    """With the candidate thresholds (more than 10 000 back, more than 60 s back) a
    capture cannot satisfy both continuations; the rule itself is tested here."""
    last = dg(1000, uptime=900_000)
    candidate = dg(1000, uptime=800_000)  # its next value is the same as last's
    following = [dg(1030, uptime=900_500), dg(1060, uptime=901_000)]
    assert flow_census.resolve_jump(candidate, last, following) == "ambiguous"
    assert flow_census.resolve_jump(candidate, None, following) == "ambiguous"
    assert flow_census.resolve_jump(candidate, last, []) == "ambiguous"


def test_resolution_margin_is_on_the_difference_from_expected() -> None:
    last = dg(500_000)
    candidate = dg(0, uptime=5_000)
    assert flow_census.resolve_jump(candidate, last, [dg(60, uptime=6_000)]) == "restart"  # d = 30
    assert flow_census.resolve_jump(candidate, last, [dg(61, uptime=6_000)]) == "ambiguous"
    assert flow_census.resolve_jump(candidate, last, [dg(500_030), dg(500_060)]) == "late"
    wrapped = dg(2**32 - 30)  # next value 0: d is taken modulo 2**32
    assert flow_census.continues(wrapped, [dg(0), dg(30)])
    assert not flow_census.continues(wrapped, [dg(2**32 - 31)])  # behind: d near 2**32


def test_resolution_margin_per_datagram_unit() -> None:
    origin = dg(100, count=12)
    assert flow_census.continues(origin, [dg(101), dg(102)], per_datagram=True)
    assert flow_census.continues(origin, [dg(102)], per_datagram=True)  # one lost
    assert not flow_census.continues(origin, [dg(103)], per_datagram=True)
    assert not flow_census.continues(origin, [dg(101)])  # per record: d = -11


def test_digests_and_ordinals_are_discarded_at_the_end_of_a_file(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 6)
    first, second = files(tmp_path, [Sent(p) for p in payloads], [Sent(payloads[0])])
    for found in (first, second):
        assert (found._keys, found._sources, found._ports, found._source_ports) == ({}, {}, {}, {})
        for flow in found.flows:
            assert not flow._recent and not flow._seen and not flow._seen_contents
            assert not flow._seen_sequences
            assert (flow._previous, flow._last, flow._highest, flow._pending) == (
                None,
                None,
                None,
                [],
            )
            assert not [
                v for v in vars(flow).values() if isinstance(v, (bytes, flow_census.Datagram))
            ]


# --- 3. Explanation models and chains ---------------------------------------------------


def model(flow: flow_census.FlowSequence, unit: str, separation: str) -> flow_census.Model:
    (found,) = [m for m in flow.models if (m.unit, m.separation) == (unit, separation)]
    return found


def fitting(flow: flow_census.FlowSequence) -> set[tuple[str, str]]:
    return {(m.unit, m.separation) for m in flow.models if m.fits}


def interleave(*sequences: list[Sent]) -> list[Sent]:
    return [sent for group in zip(*sequences, strict=True) for sent in group]


def test_every_model_is_built_in_a_fixed_order(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([30] * 3))
    assert [(m.separation, m.unit) for m in flow.models] == [
        (s, u) for s in flow_census.SEPARATIONS for u in flow_census.UNITS
    ]


def test_models_of_a_clean_sequence(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([30] * 40))
    assert fitting(flow) == {("per_record", s) for s in flow_census.SEPARATIONS}
    plain = model(flow, "per_record", "none")
    assert (plain.lost, plain.coverage_bp, plain.total("received")) == (0, 10_000, 1200)
    assert plain.transitions("first") == 1 and plain.transitions("in_sequence") == 39
    assert not any(m.interleaved for m in flow.models if m.unit == "per_record")
    per_datagram = model(flow, "per_datagram", "none")
    assert per_datagram.transitions("ahead") == 39  # 29 datagrams missing each time
    assert not per_datagram.fits


def test_late_datagram_fills_a_recorded_gap(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 40)
    payloads[2], payloads[3] = payloads[3], payloads[2]
    plain = model(one_flow(tmp_path, payloads), "per_record", "none")
    assert (plain.transitions("ahead"), plain.transitions("late")) == (1, 1)
    assert (plain.lost, plain.coverage_bp) == (0, 10_000)
    assert plain.fits


def test_behind_outside_every_gap_is_an_overlap(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 110)
    reused = netflow_sequence([30] * 110, uptime_ms=nfgen.UPTIME0 + 7)[5]
    stream = [*payloads[:50], payloads[49], reused, *payloads[50:]]  # a duplicate, a reuse
    flow = one_flow(tmp_path, stream)
    plain = model(flow, "per_record", "none")
    assert plain.total("datagrams") == 111  # the exact duplicate reaches no model
    assert plain.transitions("overlap") == 1
    assert (plain.total("received"), plain.lost) == (3300, 0)  # the overlap adds nothing
    assert plain.fits  # 1 unexplained transition in 110 moves
    short = model(one_flow(tmp_path, [*payloads[:50], reused]), "per_record", "none")
    assert short.transitions("overlap") == 1
    assert not short.fits  # 1 in 50 moves is over 1 %


def test_gaps_beyond_the_limit_are_forgotten(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 150)
    reused = netflow_sequence([30] * 150, uptime_ms=nfgen.UPTIME0 + 7)[140]
    kept = [p for i, p in enumerate(payloads) if not (i % 2 == 1 and i < 140)]  # 70 gaps
    flow = one_flow(tmp_path, [*kept, payloads[1], payloads[139], reused])
    for m in flow.models:
        if m.unit != "per_record" or m.separation == "chains":  # gaps of 60 split chains
            continue
        (sub,) = m.order
        assert (sub.gaps_forgotten, sub.forgotten_lost, sub.forgotten) == (6, 180, (30, 360))
        assert len(sub.gaps) == flow_census.MAX_GAP_RANGES - 1  # one filled afterwards
        assert sub.transitions["uncertain"] == 1  # inside the forgotten span
        assert sub.transitions["late"] == 1  # inside a recorded gap
        assert sub.transitions["overlap"] == 1  # outside both
        assert m.lost == 69 * 30
        assert m.uncertain_or_forgotten


def test_two_sequences_interleaved_by_source_port(tmp_path: Path) -> None:
    a = [Sent(p, source_port=50001) for p in netflow_sequence([30] * 20)]
    b = [Sent(p, source_port=50002) for p in netflow_sequence([30] * 20, start=700_000)]
    (found,) = files(tmp_path, interleave(a, b))
    (flow,) = found.flows
    assert fitting(flow) == {("per_record", "by_source_port"), ("per_record", "chains")}
    by_port = model(flow, "per_record", "by_source_port")
    assert (len(by_port.order), by_port.lost, by_port.interleaved) == (2, 0, True)
    assert [sub.datagrams for sub in by_port.order] == [20, 20]
    assert by_port.partition_group == model(flow, "per_record", "chains").partition_group
    assert by_port.partition_group != model(flow, "per_record", "none").partition_group
    assert not model(flow, "per_record", "none").fits


def test_exporter_advancing_per_datagram(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([5] * 40, per_datagram=True))
    assert ("per_datagram", "none") in fitting(flow)
    assert ("per_record", "none") not in fitting(flow)
    assert model(flow, "per_record", "none").transitions("overlap") == 32  # 4 in each 5
    assert model(flow, "per_datagram", "none").lost == 0


def test_exporter_advancing_per_datagram_with_a_loss(tmp_path: Path) -> None:
    payloads = netflow_sequence([5] * 40, per_datagram=True)
    del payloads[10]
    per_datagram = model(one_flow(tmp_path, payloads), "per_datagram", "none")
    assert (per_datagram.lost, per_datagram.coverage_bp) == (1, 9750)  # in datagrams
    assert per_datagram.fits


@pytest.mark.parametrize(
    ("first", "second", "fits"),
    [
        ((1, 100), (2, 100), {"by_sampling_mode"}),
        ((1, 100), (1, 200), {"by_sampling_interval"}),
        ((1, 100), (2, 200), {"by_sampling_mode", "by_sampling_interval"}),
    ],
)
def test_separation_by_sampling(
    tmp_path: Path, first: tuple[int, int], second: tuple[int, int], fits: set[str]
) -> None:
    a = netflow_sequence([30] * 20, mode=first[0], interval=first[1])
    b = netflow_sequence([30] * 20, start=700_000, mode=second[0], interval=second[1])
    (found,) = files(tmp_path, interleave([Sent(p) for p in a], [Sent(p) for p in b]))
    (flow,) = found.flows
    assert fitting(flow) == {("per_record", s) for s in fits} | {("per_record", "chains")}
    assert all(model(flow, "per_record", s).interleaved for s in fits)


def test_more_than_eight_subsequences(tmp_path: Path) -> None:
    sequences = [
        [Sent(p, source_port=50000 + n) for p in netflow_sequence([30] * 3, start=n * 100_000)]
        for n in range(10)
    ]
    (found,) = files(tmp_path, interleave(*sequences))
    (flow,) = found.flows
    by_port = model(flow, "per_record", "by_source_port")
    assert (len(by_port.order), by_port.lost, by_port.fits) == (10, 0, True)
    chains = model(flow, "per_record", "chains")
    assert len(chains.order) == flow_census.MAX_CHAINS
    assert not chains.fits


def test_subsequences_beyond_the_limit_are_not_modelled(tmp_path: Path) -> None:
    n = flow_census.MAX_SUBSEQUENCES + 2
    sequences = [
        [Sent(p, source_port=40000 + i) for p in netflow_sequence([30] * 3, start=i * 10_000)]
        for i in range(n)
    ]
    (found,) = files(tmp_path, interleave(*sequences))
    (flow,) = found.flows
    by_port = model(flow, "per_record", "by_source_port")
    assert (len(by_port.order), by_port.unmodelled) == (flow_census.MAX_SUBSEQUENCES, 6)
    assert not by_port.fits


def test_chains_separate_two_sequences_with_the_same_key(tmp_path: Path) -> None:
    a = [Sent(p) for p in netflow_sequence([30] * 20)]
    b = [Sent(p) for p in netflow_sequence([30] * 20, start=700_000)]
    (found,) = files(tmp_path, interleave(a, b))
    (flow,) = found.flows
    assert fitting(flow) == {("per_record", "chains")}
    chains = model(flow, "per_record", "chains")
    assert (len(chains.order), chains.lost, chains.fragments, chains.interleaved) == (2, 0, 0, True)


def test_chains_of_a_lossy_single_sequence(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 40)
    del payloads[20]  # d = 30: within the margin, the same chain
    chains = model(one_flow(tmp_path, payloads), "per_record", "chains")
    assert (len(chains.order), chains.lost, chains.coverage_bp) == (1, 30, 9750)
    assert chains.fits and not chains.interleaved


def test_double_loss_splits_chains_without_interleaving(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 40)
    del payloads[20:22]  # d = 60: beyond the margin, a new chain
    flow = one_flow(tmp_path, payloads)
    chains = model(flow, "per_record", "chains")
    assert (len(chains.order), chains.lost) == (2, 0)
    assert chains.fits and not chains.interleaved  # one after the other: explains nothing new
    assert model(flow, "per_record", "none").lost == 60


def test_restart_resolved_within_a_subsequence(tmp_path: Path) -> None:
    before = netflow_sequence([30] * 25, start=500_000)
    after = netflow_sequence([30] * 5, start=0, uptime_ms=5_000)
    a = [Sent(p, source_port=50001) for p in before + after]
    b = [Sent(p, source_port=50002) for p in netflow_sequence([30] * 30, start=2_000_000)]
    (found,) = files(tmp_path, interleave(a, b))
    (flow,) = found.flows
    by_port = model(flow, "per_record", "by_source_port")
    first, second = by_port.order
    assert (first.transitions["restart"], first.transitions["ambiguous"]) == (1, 0)
    assert second.transitions["restart"] == 0
    assert (by_port.lost, by_port.fits) == (0, True)


def test_very_late_datagram_before_the_capture_is_uncertain(tmp_path: Path) -> None:
    """Behind the first sequence seen, nothing confirms an overlap (D5): the
    datagram is uncertain_start, neither for nor against the fit."""
    payloads = netflow_sequence([30] * 1200)
    stream = [*payloads[1000:1100], payloads[100], *payloads[1100:1104]]
    plain = model(one_flow(tmp_path, stream), "per_record", "none")
    assert plain.transitions("uncertain_start") == 1
    assert (plain.transitions("overlap"), plain.transitions("uncertain")) == (0, 0)
    assert (plain.transitions("restart"), plain.transitions("ambiguous")) == (0, 0)
    assert (plain.total("received"), plain.lost) == (104 * 30, 0)
    assert plain.fits and not plain.uncertain_or_forgotten


def test_datagrams_behind_the_start_are_neutral(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 40)
    stream = [*payloads[5:25], payloads[2], payloads[3], payloads[4], *payloads[25:]]
    plain = model(one_flow(tmp_path, stream), "per_record", "none")
    assert plain.transitions("uncertain_start") == 3  # 3 in 37 moves would exceed 1 %
    assert plain.fits


def test_model_state_is_discarded_at_the_end_of_a_file(tmp_path: Path) -> None:
    """The partition digest is internal: compared at the end of the file, then
    discarded; only the small index of the group remains (D8)."""
    a = [Sent(p, source_port=50001) for p in netflow_sequence([30] * 5)]
    b = [Sent(p, source_port=50002) for p in netflow_sequence([30] * 5, start=700_000)]
    (found,) = files(tmp_path, interleave(a, b))
    for m in found.flows[0].models:
        assert m.subsequences == {} and m._switches == {} and m._partition is None
        assert 0 <= m.partition_group < len(flow_census.SEPARATIONS) * 2
        held = {k: v for k, v in vars(m).items() if k not in ("unit", "separation")}
        assert not [v for v in held.values() if isinstance(v, (bytes, str))]
        for sub in m.order:
            assert (sub._last, sub._expected, sub._pending) == (None, None, [])


def test_one_late_datagram_inside_another_subsequence_is_not_interleaving(
    tmp_path: Path,
) -> None:
    payloads = netflow_sequence([30] * 20)
    a = [Sent(p, source_port=50001) for p in payloads[:10]]
    b = [Sent(p, source_port=50002) for p in payloads[10:]]
    stream = [*a[:9], *b[:5], a[9], *b[5:]]  # A->B twice, B->A once
    (found,) = files(tmp_path, stream)
    by_port = model(found.flows[0], "per_record", "by_source_port")
    assert len(by_port.order) == 2
    assert not by_port.interleaved


def test_alternations_needed_in_each_direction(tmp_path: Path) -> None:
    a = [Sent(p, source_port=50001) for p in netflow_sequence([30] * 3)]
    b = [Sent(p, source_port=50002) for p in netflow_sequence([30] * 3, start=700_000)]
    for stream, expected in (
        ([a[0], b[0], a[1], b[1], a[2], b[2]], True),  # A->B 3, B->A 2
        ([a[0], a[1], b[0], a[2], b[1], b[2]], False),  # A->B 2, B->A 1
    ):
        (found,) = files(tmp_path, stream)
        assert model(found.flows[0], "per_record", "by_source_port").interleaved is expected


def test_identical_datagram_from_another_source_port(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 40)
    stream = [Sent(p, source_port=50001) for p in payloads]
    stream.insert(11, Sent(payloads[10], source_port=50002))  # same content, other port
    stream.insert(12, Sent(payloads[10], source_port=50001))  # an exact duplicate
    (found,) = files(tmp_path, stream)
    (flow,) = found.flows
    assert flow.anomalies["cross_port_identical"] == 1
    assert flow.anomalies["duplicates"] == 1
    assert flow.anomalies["sequence_reused"] == 0
    for m in flow.models:  # every model accounts for the same 41 datagrams
        assert m.cross_port_identical == 1
        neutral = 0 if m.separation == "by_source_port" else m.cross_port_identical
        assert m.total("datagrams") + m.unmodelled + neutral == 41
    by_port = model(flow, "per_record", "by_source_port")
    assert [sub.datagrams for sub in by_port.order] == [40, 1]
    assert model(flow, "per_record", "none").transitions("overlap") == 0


# --- 4. Conclusions and flow selection --------------------------------------------------


def concluded(flow: flow_census.FlowSequence) -> tuple[str, str, str, str | None]:
    c = flow.conclusion
    return (c.conclusion, c.evidence, c.loss_cause, c.unit)


INSUFFICIENT = ("insufficient", "undetermined", None)


def test_too_few_datagrams(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([30] * 5))
    assert concluded(flow) == ("too_few_datagrams", *INSUFFICIENT)


def test_no_explanation_fits(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 60)[::2]  # every other datagram withheld
    flow = one_flow(tmp_path, payloads)
    assert not flow_census.explanations(flow.models)
    assert concluded(flow) == ("no_explanation_fits", *INSUFFICIENT)


def test_single_record_datagrams_cannot_tell_the_unit(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([1] * 30))
    assert model(flow, "per_record", "none").fits and model(flow, "per_datagram", "none").fits
    assert [(m.unit, m.separation) for m in flow_census.explanations(flow.models)] == [
        ("per_record", "none"),
        ("per_datagram", "none"),
    ]
    assert concluded(flow) == ("several_explanations_fit", *INSUFFICIENT)


def test_only_the_chains_fit(tmp_path: Path) -> None:
    a = [Sent(p) for p in netflow_sequence([30] * 20)]
    b = [Sent(p) for p in netflow_sequence([30] * 20, start=700_000)]
    (found,) = files(tmp_path, interleave(a, b))
    assert concluded(found.flows[0]) == ("compatible_with_interleaving", *INSUFFICIENT)


def test_single_sequence_per_record(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence([30] * 40))
    assert concluded(flow) == ("single_sequence_per_record", "conclusive", "none", None)


def test_single_sequence_per_record_with_loss(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 41)
    del payloads[20]
    flow = one_flow(tmp_path, payloads)
    assert concluded(flow) == ("single_sequence_per_record", "conclusive", "real_or_capture", None)


VARIABLE = [5, 7, 3, 6, 4, 9, 2, 8]  # varying counts, as real exporters send


def test_single_sequence_per_datagram(tmp_path: Path) -> None:
    flow = one_flow(tmp_path, netflow_sequence(VARIABLE * 4, per_datagram=True))
    assert concluded(flow) == ("single_sequence_per_datagram", "conclusive", "none", None)


def test_constant_counts_per_datagram_are_also_interleaved_chains(tmp_path: Path) -> None:
    """With a constant count of 5 and a step of 1 per datagram, five interleaved
    per-record sequences of step 5 give exactly the same datagrams: the data
    cannot tell them apart, and the census says so."""
    flow = one_flow(tmp_path, netflow_sequence([5] * 30, per_datagram=True))
    chains = model(flow, "per_record", "chains")
    assert (len(chains.order), chains.fits, chains.interleaved) == (5, True, True)
    assert concluded(flow) == ("several_explanations_fit", *INSUFFICIENT)


def test_conclusion_follows_the_fitting_model_not_the_fewest_losses(tmp_path: Path) -> None:
    payloads = netflow_sequence(VARIABLE * 5, per_datagram=True)
    del payloads[12]  # per record it hides among the overlaps
    flow = one_flow(tmp_path, payloads)
    per_record, per_datagram = (model(flow, u, "none") for u in flow_census.UNITS)
    assert per_record.lost < per_datagram.lost and not per_record.fits and per_datagram.fits
    assert concluded(flow) == (
        "single_sequence_per_datagram",
        "conclusive",
        "real_or_capture",
        None,
    )


def test_interleaved_by_source_port(tmp_path: Path) -> None:
    a = [Sent(p, source_port=50001) for p in netflow_sequence([30] * 20)]
    b = [Sent(p, source_port=50002) for p in netflow_sequence([30] * 20, start=700_000)]
    (found,) = files(tmp_path, interleave(a, b))
    assert concluded(found.flows[0]) == (
        "interleaved_by_source_port",
        "conclusive",
        "none",
        "per_record",
    )


def test_interleaved_by_source_port_per_datagram(tmp_path: Path) -> None:
    a = [Sent(p, source_port=50001) for p in netflow_sequence([5] * 20, per_datagram=True)]
    b = netflow_sequence([5] * 20, per_datagram=True, start=700_000)
    (found,) = files(tmp_path, interleave(a, [Sent(p, source_port=50002) for p in b]))
    assert concluded(found.flows[0]) == (
        "interleaved_by_source_port",
        "conclusive",
        "none",
        "per_datagram",
    )


@pytest.mark.parametrize(
    ("first", "second", "conclusion"),
    [
        ((1, 100), (2, 100), "interleaved_by_sampling_mode"),
        ((1, 100), (1, 200), "interleaved_by_sampling_interval"),
        ((1, 100), (2, 200), "interleaved_by_sampling_mode"),  # the simplest names it
    ],
)
def test_interleaved_by_sampling(
    tmp_path: Path, first: tuple[int, int], second: tuple[int, int], conclusion: str
) -> None:
    a = netflow_sequence([30] * 20, mode=first[0], interval=first[1])
    b = netflow_sequence([30] * 20, start=700_000, mode=second[0], interval=second[1])
    (found,) = files(tmp_path, interleave([Sent(p) for p in a], [Sent(p) for p in b]))
    assert concluded(found.flows[0]) == (conclusion, "conclusive", "none", "per_record")


def test_gap_limit_reached(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 1500)
    lost = range(1301, 1441, 2)  # 70 gaps near the end; the first 6 are forgotten
    kept = [p for i, p in enumerate(payloads) if i not in lost]
    flow = one_flow(tmp_path, [*kept, payloads[1301]])  # inside a forgotten gap
    plain = model(flow, "per_record", "none")
    assert plain.fits and plain.transitions("uncertain") == 1
    assert concluded(flow) == ("gap_limit_reached", *INSUFFICIENT)


def test_separations_that_do_not_interleave_explain_nothing_new(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 41)
    del payloads[20:22]  # two chains, one after the other
    flow = one_flow(tmp_path, payloads)
    assert model(flow, "per_record", "chains").fits
    assert concluded(flow) == ("single_sequence_per_record", "conclusive", "real_or_capture", None)


def test_every_conclusion_is_in_the_vocabulary(tmp_path: Path) -> None:
    for n, counts in enumerate(([30] * 5, [30] * 40, [1] * 30)):
        flow = one_flow(tmp_path / str(n), netflow_sequence(counts))
        assert flow.conclusion.conclusion in flow_census.CONCLUSIONS
        assert flow.conclusion.evidence in flow_census.EVIDENCE
        assert flow.conclusion.loss_cause in flow_census.LOSS_CAUSES


def test_criteria_constants() -> None:
    assert dict(flow_census.CRITERIA) == {
        "min_coverage_bp": 9500,
        "max_unexplained_percent": 1,
        "min_subsequence_datagrams": 3,
        "min_alternations": 2,
        "min_flow_datagrams": 20,
        "max_gap_ranges": 64,
        "max_detailed_flows": 32,
    }


def forty_flows() -> list[Sent]:
    stream = []
    for i in range(40):
        payloads = netflow_sequence([30] * 21)
        if i == 39:
            del payloads[10]  # the only anomaly, in the last flow to appear
        stream += [Sent(p, destination_port=3000 + i) for p in payloads]
    return stream


def test_detailed_flows_and_file_totals(tmp_path: Path) -> None:
    (found,) = files(tmp_path, forty_flows())
    assert len(found.flows) == 40
    detailed = [f.number for f in found.detailed]
    assert len(detailed) == flow_census.MAX_DETAILED_FLOWS
    assert 40 in detailed and detailed == sorted(detailed)
    assert detailed == [*range(1, 32), 40]  # then by flow number
    assert found.totals() == {
        "flows": 40,
        "flows_detailed": 32,
        "flows_not_detailed": 8,
        "flow_limit_reached": 0,
        "untracked_datagrams": 0,
        "untracked_records": 0,
        "datagrams": 40 * 21 - 1,
        "records": (40 * 21 - 1) * 30,
        "apparently_lost_records_current_rule": 30,
        "duplicates": 0,
        "late": 0,
        "restarts": 0,
        "restarts_ambiguous": 0,
    }


def test_detailed_flows_are_the_same_over_two_runs(tmp_path: Path) -> None:
    runs = []
    for n in range(2):
        (found,) = files(tmp_path / str(n), forty_flows())
        runs.append(([(f.number, f.conclusion) for f in found.detailed], found.totals()))
    assert runs[0] == runs[1]


def test_more_anomalies_first(tmp_path: Path) -> None:
    stream = []
    for i in range(40):
        payloads = netflow_sequence([30] * 21)
        if i in (5, 38):
            stream.append(Sent(payloads[3], destination_port=3000 + i))  # one duplicate
        if i == 38:
            stream += [Sent(payloads[4], destination_port=3000 + i)] * 3  # three more
        stream += [Sent(p, destination_port=3000 + i) for p in payloads]
    (found,) = files(tmp_path, stream)
    ranked = sorted(found.flows, key=lambda f: (-flow_census.anomaly_score(f), f.number))
    assert [f.number for f in ranked[:2]] == [39, 6]
    assert flow_census.anomaly_score(found.flows[0]) == 0  # per-datagram losses are not anomalies
    assert {39, 6} <= {f.number for f in found.detailed}


def test_untracked_flows_in_the_totals(tmp_path: Path) -> None:
    payload = netflow_sequence([2])[0]
    n = flow_census.MAX_TRACKED_FLOWS + 3
    (found,) = files(tmp_path, [Sent(payload, destination_port=1000 + i) for i in range(n)])
    totals = found.totals()
    assert (totals["flows"], totals["flows_detailed"]) == (flow_census.MAX_TRACKED_FLOWS, 32)
    assert (totals["flow_limit_reached"], totals["untracked_datagrams"]) == (1, 3)
    assert (totals["datagrams"], totals["records"]) == (n, 2 * n)


def test_coverage_base_is_the_same_in_every_model(tmp_path: Path) -> None:
    """Identical datagrams from another source port reach every model: neutral
    duplicates where the port does not separate, classified without adding
    received units where it does. Every model accounts for the same datagrams and
    the same received units of its unit; received plus lost differs only by the
    losses each model finds, which is what coverage compares."""
    payloads = netflow_sequence([30] * 40)
    stream = []
    for i, p in enumerate(payloads):
        stream.append(Sent(p, source_port=50001))
        if 10 <= i < 20:  # a copy of ten of them from another port
            stream.append(Sent(p, source_port=50002))
    (found,) = files(tmp_path, stream)
    (flow,) = found.flows
    assert flow.anomalies["cross_port_identical"] == 10
    received: dict[str, set[int]] = {}
    for m in flow.models:
        assert m.cross_port_identical == 10
        neutral = 0 if m.separation == "by_source_port" else m.cross_port_identical
        assert m.total("datagrams") + m.unmodelled + neutral == 50
        received.setdefault(m.unit, set()).add(m.total("received"))
    assert received == {"per_record": {1200}, "per_datagram": {40}}
    lossless = [m for m in flow.models if m.unit == "per_record"]
    assert {m.total("received") + m.lost for m in lossless} == {1200}  # the same base
    by_port = model(flow, "per_record", "by_source_port")
    assert [sub.received for sub in by_port.order] == [1200, 0]
    assert by_port.total("moves") == model(flow, "per_record", "none").total("moves") == 39


def test_diagnostic_limits_give_priority(tmp_path: Path) -> None:
    """With no apparent loss by the current rule, a flow still comes first when
    its conclusion is ambiguous or a model reaches a limit (D10)."""
    rotating = [  # one sequence, each datagram from another source port
        Sent(p, source_port=40000 + i, destination_port=3039)
        for i, p in enumerate(netflow_sequence([30] * 70))
    ]
    single_record = [Sent(p, destination_port=3039) for p in netflow_sequence([1] * 30)]
    for last, check in (
        (rotating, lambda f: model(f, "per_record", "by_source_port").unmodelled == 6),
        (single_record, lambda f: f.conclusion.conclusion == "several_explanations_fit"),
    ):
        stream = [
            Sent(p, destination_port=3000 + i)
            for i in range(39)
            for p in netflow_sequence([30] * 21)
        ]
        (found,) = files(tmp_path, [*stream, *last])
        flow = found.flows[39]
        assert check(flow) and flow.current.lost == 0
        assert flow_census.anomaly_score(flow) > 0
        assert flow.detailed
        assert found.totals()["flows_not_detailed"] == 8


def test_uncertain_transitions_are_anomalies(tmp_path: Path) -> None:
    payloads = netflow_sequence([30] * 40)
    flow = one_flow(tmp_path, [*payloads[5:25], payloads[2], *payloads[25:]])
    assert model(flow, "per_record", "none").transitions("uncertain_start") == 1
    assert flow.conclusion.conclusion == "single_sequence_per_record"
    assert flow.anomalies["late"] == 1
    assert flow_census.anomaly_score(flow) == flow.anomalies.total() + 1  # uncertain_start


# --- 5. Output and errors ---------------------------------------------------------------

VALUE = re.compile(r"\d+|[a-z_]+|[a-z0-9_]+=\d+(?: [a-z0-9_]+=\d+)*")
SECTION_LINE = re.compile(r"netflow/5 sequence [a-z0-9_/ ]+: (?:" + VALUE.pattern + ")")
DETAIL_ONLY = re.compile(r" (current_rule|detail|reason|subsequence \w+): ")


def run_main(capsys: pytest.CaptureFixture[str], *args: object) -> tuple[int, str, str]:
    code = flow_census.main([str(a) for a in args])
    out, err = capsys.readouterr()
    return code, out, err


def section(out: str) -> list[str]:
    lines = out.splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith(flow_census.SECTION))
    assert all(LINE.fullmatch(line) for line in lines[:first])  # the existing lines
    return lines[first:]


def check_grammar(lines: list[str]) -> None:
    for line in lines:
        assert SECTION_LINE.fullmatch(line), line
        value = line.rpartition(": ")[2]
        if re.fullmatch(r"[a-z_]+", value):
            assert value in flow_census.VOCABULARY, line


def mixed_capture(tmp_path: Path) -> Path:
    """Several situations in one file: two sequences interleaved by source port,
    a per-datagram exporter, a lossy flow, ten sequences interleaved by source port."""
    a = [Sent(p, source_port=50001) for p in netflow_sequence([30] * 20)]
    b = [Sent(p, source_port=50002) for p in netflow_sequence([30] * 20, start=700_000)]
    per_datagram = netflow_sequence(VARIABLE * 4, per_datagram=True, engine_id=1)
    lossy = netflow_sequence([30] * 30, engine_id=2)
    del lossy[7]
    ports = interleave(
        *(
            [
                Sent(p, source_port=50000 + n)
                for p in netflow_sequence([30] * 4, start=n * 10**5, engine_id=3)
            ]
            for n in range(10)
        )
    )
    stream = [
        *interleave(a, b),
        *[Sent(p) for p in per_datagram],
        *[Sent(p) for p in lossy],
        *ports,
    ]
    return sent_capture(tmp_path / "mixed.pcap", stream)


@pytest.mark.parametrize("detail", [False, True])
def test_section_grammar_and_vocabulary(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], detail: bool
) -> None:
    args = ["--detail"] if detail else []
    code, out, err = run_main(capsys, *args, mixed_capture(tmp_path))
    assert (code, err) == (0, "")
    lines = section(out)
    check_grammar(lines)
    assert lines[0] == "netflow/5 sequence criteria: experimental"
    criteria = [f"netflow/5 sequence criterion {n}: {v}" for n, v in flow_census.CRITERIA]
    assert lines[1 : 1 + len(criteria)] == criteria
    assert "netflow/5 sequence criterion max_detailed_flows: 32" in criteria
    assert lines[1 + len(criteria)].startswith("netflow/5 sequence file 1 totals: flows=4 ")


def test_lines_before_the_section_are_unchanged(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = mixed_capture(tmp_path)
    totals, netflow, _ = flow_census.census([path])
    before = flow_census.render(totals, netflow) + "\n"
    for args in ([path], ["--detail", path], [path, "--detail"]):
        _, out, _ = run_main(capsys, *args)
        assert out.split(flow_census.SECTION, 1)[0] == before


def test_compact_and_detailed_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = mixed_capture(tmp_path)
    _, compact, _ = run_main(capsys, path)
    _, detailed, _ = run_main(capsys, "--detail", path)
    compact_lines, detailed_lines = section(compact), section(detailed)
    assert [line for line in detailed_lines if not DETAIL_ONLY.search(line)] == compact_lines
    assert not [line for line in compact_lines if DETAIL_ONLY.search(line)]
    flow_lines = [line for line in compact_lines if " flow 1 " in line]
    assert len(flow_lines) == 3 + 10 + 4  # counts, gaps, anomalies, models, conclusion
    assert "netflow/5 sequence file 1 flow 1 conclusion: interleaved_by_source_port" in flow_lines
    assert "netflow/5 sequence file 1 flow 1 conclusion unit: per_record" in flow_lines
    model_lines = [line for line in flow_lines if " model " in line]
    assert len(model_lines) == 10
    assert sum(" chains heuristic: " in line for line in model_lines) == 2
    assert (
        "netflow/5 sequence file 1 flow 1 model per_record by_source_port: subsequences=2 "
        "apparently_lost_records=0 coverage_bp=10000 unexplained_bp=0 fits=1" in model_lines
    )
    assert (
        "netflow/5 sequence file 1 flow 2 model per_datagram none: subsequences=1 "
        "apparently_lost_datagrams=0 coverage_bp=10000 unexplained_bp=0 fits=1" in compact_lines
    )
    # The current rule's net loss is negative for a per-datagram exporter (late
    # datagrams give flows back); like the existing lost_flows line, it prints 0.
    assert (
        "netflow/5 sequence file 1 flow 2 counts: datagrams=32 records=176 "
        "apparently_lost_records_current_rule=0" in compact_lines
    )


def test_detail_subsequences_beyond_eight_are_added_up(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    _, out, _ = run_main(capsys, "--detail", mixed_capture(tmp_path))
    prefix = "netflow/5 sequence file 1 flow 4 model per_record by_source_port subsequence"
    lines = [line for line in section(out) if line.startswith(prefix)]
    assert [line[len(prefix) :].split(":")[0] for line in lines] == [
        *(f" {n}" for n in range(1, 9)),
        " other",
    ]
    assert (
        lines[-1] == f"{prefix} other: datagrams=8 records=240 apparently_lost_records=0 loss_bp=0"
    )
    detail = "netflow/5 sequence file 1 flow 3 model per_record none detail: "
    (line,) = [x for x in section(out) if x.startswith(detail)]
    assert "gaps_forgotten=0 interleaved=0" in line and "fragments" not in line


def test_capture_without_netflow(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = [e.payload for e in gen.Timeline().interval_emissions(0)[:3]]
    code, out, _ = run_main(capsys, write(tmp_path / "s.pcap", udp_records(payloads)))
    lines = section(out)
    assert code == 0
    assert len(lines) == 1 + len(flow_census.CRITERIA) + 1
    assert lines[-1] == (
        "netflow/5 sequence file 1 totals: flows=0 flows_detailed=0 flows_not_detailed=0 "
        "flow_limit_reached=0 untracked_datagrams=0 untracked_records=0 datagrams=0 records=0 "
        "apparently_lost_records_current_rule=0 duplicates=0 late=0 restarts=0 "
        "restarts_ambiguous=0"
    )


def test_one_totals_line_per_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payload = netflow_sequence([2])[0]
    n = flow_census.MAX_TRACKED_FLOWS + 1
    over = sent_capture(
        tmp_path / "o.pcap", [Sent(payload, destination_port=1000 + i) for i in range(n)]
    )
    _, out, _ = run_main(capsys, mixed_capture(tmp_path), over)
    totals = [line for line in section(out) if " totals: " in line]
    assert [line.split(" totals:")[0] for line in totals] == [
        "netflow/5 sequence file 1",
        "netflow/5 sequence file 2",
    ]
    assert " flows_not_detailed=992 flow_limit_reached=1 untracked_datagrams=1 " in totals[1]


TOKEN = "zqxjtoken"


def test_unknown_option(capsys: pytest.CaptureFixture[str]) -> None:
    for args in (["--bogus", f"/data/{TOKEN}.pcap"], [f"-{TOKEN}"], ["--detail"], []):
        code, out, err = run_main(capsys, *args)
        assert (code, out, err) == (2, "", flow_census.USAGE + "\n")


def test_missing_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run_main(capsys, tmp_path / TOKEN / f"{TOKEN}.pcap")
    assert (code, out, err) == (2, "", "file 1: unreadable file\n")


def test_directory_instead_of_a_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = tmp_path / TOKEN
    folder.mkdir()
    good = capture(tmp_path, netflow_sequence([30] * 3))
    code, out, err = run_main(capsys, good, folder)
    assert (code, out, err) == (2, "", "file 2: unreadable file\n")


def test_pcapng_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / f"{TOKEN}.pcapng"
    path.write_bytes(gen.pcapng_header())
    code, out, err = run_main(capsys, path)
    assert (code, out) == (2, "")
    assert err.startswith("file 1: unsupported file: pcapng is not supported")
    assert TOKEN not in err


def test_truncated_capture(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    folder = tmp_path / TOKEN
    folder.mkdir()
    path = folder / f"{TOKEN}.pcap"
    write(path, netflow_records([Sent(p) for p in netflow_sequence([30] * 5)]), truncate_last=9)
    code, out, err = run_main(capsys, "--detail", path)
    assert (code, err) == (0, "")
    assert TOKEN not in out
    check_grammar(section(out))


def test_internal_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(paths: list[Path]) -> None:
        raise RuntimeError(f"{TOKEN} {paths}")

    monkeypatch.setattr(flow_census, "census", broken)
    code, out, err = run_main(capsys, tmp_path / f"{TOKEN}.pcap")
    assert (code, out, err) == (3, "", "internal error\n")


def test_nothing_identifying_in_the_diagnostic(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """RNF-04 with and without --detail: addresses (IPv4 and IPv6), source and
    destination ports, engine ids, sampling values, the token in the folder and
    file names, capture timestamps, payload bytes, payload and partition digests."""
    v4 = [
        Sent(p, source="192.0.2.147", source_port=47311 + n % 2, destination_port=39417)
        for n, p in enumerate(
            netflow_sequence([30] * 40, engine_type=1, engine_id=187, mode=1, interval=9137)
        )
    ]
    v6 = [
        Sent(p, source="2001:db8::9c3", source_port=58219, destination_port=39418)
        for p in netflow_sequence(
            VARIABLE * 5, per_datagram=True, engine_id=229, mode=2, interval=12011
        )
    ]
    folder = tmp_path / f"case-{TOKEN}"
    folder.mkdir()
    path = sent_capture(folder / f"{TOKEN}.pcap", [*v4, *v6])
    payloads = [s.payload for s in (*v4, *v6)]
    words = ["47311", "47312", "58219", "39417", "39418", "187", "229"]
    sampling = {"9137", "12011"}  # shown by the existing lines (NF1), never by the section
    texts = ["192.0.2.147", "2001:db8::9c3", "2001:0db8", TOKEN, "case-", ".pcap"]
    texts += [flow_helpers_netflow_collectors()]
    texts += [p[:8].hex() for p in payloads]
    texts += [hashlib.blake2b(p, digest_size=8).hexdigest() for p in payloads]
    texts += [t for t in identifying_tokens(payloads) if not t.isdigit() or len(t) > 5]
    for args in ([path], ["--detail", path]):
        code, out, err = run_main(capsys, *args)
        assert (code, err) == (0, "")
        both = out + err
        for text in texts:
            assert text not in both, text
        numbers = set(re.findall(r"\d+", both))
        assert not numbers & set(words)
        assert not set(re.findall(r"\d+", "\n".join(section(out)))) & sampling
        assert not re.search(r"[0-9a-f]{16}", both)  # no digest of any kind
        assert not re.search(r"\d{10}", both)  # no absolute timestamp
        check_grammar(section(out))


def flow_helpers_netflow_collectors() -> str:
    import flow_helpers

    return flow_helpers.NETFLOW_COLLECTOR


def test_unexplained_bp_explains_a_model_that_does_not_fit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A per-datagram exporter: the per-record model loses nothing and covers
    everything, yet does not fit; unexplained_bp shows why, and --detail names it."""
    path = capture(tmp_path, netflow_sequence(VARIABLE * 4, per_datagram=True))
    _, out, _ = run_main(capsys, "--detail", path)
    lines = section(out)
    check_grammar(lines)
    prefix = "netflow/5 sequence file 1 flow 1 model per_record none"
    (compact,) = [line for line in lines if line.startswith(prefix + ":")]
    flow = one_flow(tmp_path / "again", netflow_sequence(VARIABLE * 4, per_datagram=True))
    m = model(flow, "per_record", "none")
    assert compact == (
        f"{prefix}: subsequences=1 apparently_lost_records=0 coverage_bp=10000 "
        f"unexplained_bp={m.unexplained_bp} fits=0"
    )
    assert m.unexplained_bp > 100  # over 1 %
    assert f"{prefix} reason: unexplained_above_max" in lines
    assert "netflow/5 sequence file 1 flow 1 model per_datagram none reason: fits" in lines


def test_reasons_follow_the_fit_without_changing_it(tmp_path: Path) -> None:
    cases = {
        "resets": netflow_sequence([30] * 10) + netflow_sequence([30] * 10, start=5_000_000),
        "coverage": netflow_sequence([30] * 60)[::2],
        "chains": [  # one sequence split by a double loss: two chains, one after the other
            p for i, p in enumerate(netflow_sequence([30] * 41)) if i not in (20, 21)
        ],
    }
    seen = set()
    for name, payloads in cases.items():
        flow = one_flow(tmp_path / name, payloads)
        for m in flow.models:
            reasons = m.reasons()
            assert set(reasons) <= set(flow_census.REASONS)
            fit_failures = set(reasons) - {"fits", "not_interleaved", "gap_limit"}
            assert m.fits == (not fit_failures)
            seen.update(reasons)
    assert {"resets", "coverage_below_min", "not_interleaved", "fits"} <= seen
    chains = model(one_flow(tmp_path / "c2", cases["chains"]), "per_record", "chains")
    assert chains.reasons() == ["not_interleaved"]


# --- Verification gaps (closing review) -------------------------------------------------


def test_variable_records_conclude_per_record(tmp_path: Path) -> None:
    """Spec "Variable records per datagram", with enough datagrams to conclude."""
    counts = [2, 30, 7, 13, 5, 30, 21, 2, 9, 17, 30, 4, 11, 26, 3, 8, 30, 15, 6, 19, 2, 12]
    assert len(counts) >= flow_census.MIN_FLOW_DATAGRAMS and min(counts) >= 2
    flow = one_flow(tmp_path, netflow_sequence(counts))
    assert flow.current.lost == 0
    plain = model(flow, "per_record", "none")
    assert (plain.lost, plain.coverage_bp, plain.fits) == (0, 10_000, True)
    assert not model(flow, "per_datagram", "none").fits
    assert not any(m.fits for m in flow.models if m.unit == "per_datagram")
    assert concluded(flow) == ("single_sequence_per_record", "conclusive", "none", None)


def test_duplicates_do_not_inflate_received_units(tmp_path: Path) -> None:
    """Spec "Duplicated datagrams": 2 duplicates, full coverage, nothing added."""
    payloads = netflow_sequence([30] * 40)
    clean = one_flow(tmp_path / "clean", payloads)
    flow = one_flow(
        tmp_path / "dup",
        [*payloads[:10], payloads[4], *payloads[10:30], payloads[25], *payloads[30:]],
    )
    assert flow.datagrams == 42
    assert (flow.anomalies["duplicates"], flow.anomalies["sequence_reused"]) == (2, 0)
    plain = model(flow, "per_record", "none")
    assert (plain.lost, plain.coverage_bp) == (0, 10_000)
    for m, base in zip(flow.models, clean.models, strict=True):
        assert m.total("received") == base.total("received")
        assert m.total("datagrams") == base.total("datagrams") == 40
    assert plain.total("received") == 40 * 30
    assert concluded(flow) == concluded(clean)


def test_internal_error_while_a_file_is_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spec "Internal error": the failure happens in the middle of reading the
    second file, with the token in the folder, the file and the exception."""
    folder = tmp_path / f"case-{TOKEN}"
    folder.mkdir()
    first = sent_capture(folder / f"{TOKEN}-a.pcap", [Sent(p) for p in netflow_sequence([30] * 5)])
    second = sent_capture(folder / f"{TOKEN}-b.pcap", [Sent(p) for p in netflow_sequence([30] * 5)])
    real, seen = flow_census.classify, []

    def failing(data: bytes) -> str:
        seen.append(data)
        if len(seen) == 8:  # the third datagram of the second file
            raise RuntimeError(f"{TOKEN} {second} {data.hex()}")
        return real(data)

    monkeypatch.setattr(flow_census, "classify", failing)
    for args in ([first, second], ["--detail", first, second]):
        seen.clear()
        code, out, err = run_main(capsys, *args)
        assert (code, out, err) == (3, "", "internal error\n")
        assert len(seen) == 8
        for text in (TOKEN, "case-", ".pcap", "Traceback", "RuntimeError", "192.0.2"):
            assert text not in out + err

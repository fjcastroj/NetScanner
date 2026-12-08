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


# --- 2. Sequence flows, counts and joint backward jumps ---------------------------------


def files(tmp_path: Path, *captures: list[Sent]) -> list[flow_census.FileSequences]:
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
    for m in flow.models:
        expected = 41 if m.separation == "by_source_port" else 40
        assert m.total("datagrams") + m.unmodelled == expected
    by_port = model(flow, "per_record", "by_source_port")
    assert [sub.datagrams for sub in by_port.order] == [40, 1]
    assert model(flow, "per_record", "none").transitions("overlap") == 0

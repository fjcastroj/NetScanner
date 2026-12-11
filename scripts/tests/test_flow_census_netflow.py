# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow v5 lines of scripts/flow_census.py (add-netflow-v5-input task 8.3, design D14)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from flow_helpers import LINE, REPO, gen, identifying_tokens, udp_records, write

import flow_census

if str(REPO / "lab" / "sflow") not in sys.path:
    sys.path.insert(0, str(REPO / "lab" / "sflow"))

import netflow as nfgen

NETFLOW_LINE = LINE  # "label: number", the same fixed format


def run(capsys: pytest.CaptureFixture[str], *paths: Path) -> tuple[int, dict[str, int], str]:
    code = flow_census.main([str(p) for p in paths])
    out, err = capsys.readouterr()
    out = out.split("netflow/5 sequence", 1)[0]  # the lines before the sequence diagnostic
    counts = {}
    for line in out.splitlines():
        label, _, value = line.rpartition(": ")
        counts[label] = int(value)
    return code, counts, out + err


def generator_payloads(intervals: int, **kwargs: object) -> list[bytes]:
    timeline = nfgen.Timeline(**kwargs)  # type: ignore[arg-type]
    return [e.payload for k in range(intervals) for e in timeline.interval_emissions(k)]


def test_records_and_lost_flows_of_the_generator(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    payloads = generator_payloads(4, drop_every=2)  # datagrams 2 and 4 withheld
    code, counts, _ = run(capsys, write(tmp_path / "n.pcap", udp_records(payloads)))
    assert code == 0
    assert counts["protocol netflow/5"] == 2
    assert counts["netflow/5 records"] == 29 + 30
    assert counts["netflow/5 lost_flows"] == 30  # datagram 4 is the last: not seen as lost
    assert counts["netflow/5 malformed_datagrams"] == 0
    assert counts["netflow/5 sampling mode 0 interval 0"] == 2


def test_sampling_modes_and_intervals(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    unsampled = generator_payloads(2)
    sampled = generator_payloads(2, sampling=100)
    _, counts, _ = run(capsys, write(tmp_path / "s.pcap", udp_records(unsampled + sampled)))
    assert counts["netflow/5 sampling mode 0 interval 0"] == 2
    assert counts["netflow/5 sampling mode 1 interval 100"] == 2
    assert counts["netflow/5 sampling other"] == 0


def test_exporter_restart(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    before = nfgen.sample_datagram(uptime_ms=10_000_000, sequence=5000)
    after = nfgen.sample_datagram(uptime_ms=10_000, sequence=0)
    _, counts, _ = run(capsys, write(tmp_path / "x.pcap", udp_records([before, after])))
    assert counts["netflow/5 exporter_restarts"] == 1
    assert counts["netflow/5 lost_flows"] == 0


def test_at_most_eight_sampling_pairs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = [nfgen.sample_datagram(mode=1, interval=n, sequence=3 * n) for n in range(2, 12)]
    _, counts, out = run(capsys, write(tmp_path / "p.pcap", udp_records(payloads)))
    assert len([k for k in counts if k.startswith("netflow/5 sampling mode")]) == 8
    assert counts["netflow/5 sampling other"] == 2
    assert all(NETFLOW_LINE.fullmatch(line) for line in out.splitlines())


def test_malformed_and_invalid(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    good = nfgen.sample_datagram()
    zero = nfgen.datagram(
        [nfgen.Flow5("192.0.2.1", "192.0.2.2", 1, 2, 0, 0, 1, 1)],
        uptime_ms=1,
        unix_secs=1,
        sequence=3,
    )
    payloads = [good, good[:-10], nfgen.sample_datagram(count=2), zero]
    _, counts, _ = run(capsys, write(tmp_path / "m.pcap", udp_records(payloads)))
    assert counts["protocol netflow/5"] == 4
    assert counts["netflow/5 malformed_datagrams"] == 2
    assert counts["netflow/5 records"] == 3
    assert counts["netflow/5 invalid_records"] == 1


def test_reordered_datagram(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    a, b, c = generator_payloads(3)
    _, counts, _ = run(capsys, write(tmp_path / "r.pcap", udp_records([a, c, b])))
    assert counts["netflow/5 out_of_order"] == 1
    assert counts["netflow/5 lost_flows"] == 0


def test_nothing_identifying(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    payloads = generator_payloads(3, sampling=100, probe=True)
    _, _, out = run(capsys, write(tmp_path / "i.pcap", udp_records(payloads)))
    tokens = [*identifying_tokens(payloads), nfgen.EXPORTER, str(nfgen.IF_IN), str(nfgen.IF_OUT)]
    tokens += ["192.0.2.10", "198.51.100.20", "192.0.2.99", "51000", "52000", "8080"]
    for token in tokens:
        assert token not in out
    assert all(LINE.fullmatch(line) for line in out.splitlines())


def test_census_and_receiver_count_the_same_losses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Hypothesis NF3 is checked by comparing both; on synthetic data they must agree."""
    sys.path.insert(0, str(REPO / "backend" / "src"))
    from netscanner.netflow.decode import Datagram, decode
    from netscanner.netflow.sequence import SequenceTracker

    payloads = generator_payloads(6, drop_every=3)  # 3 and 6 withheld; 6 is the last
    _, counts, _ = run(capsys, write(tmp_path / "l.pcap", udp_records(payloads)))
    tracker = SequenceTracker()
    lost = 0
    for data in payloads:
        d = decode(data)
        assert isinstance(d, Datagram)
        h = d.header
        lost += tracker.observe(
            (1, 2055, h.engine_type, h.engine_id), h.flow_sequence, h.count, h.sys_uptime
        ).lost
    assert counts["netflow/5 lost_flows"] == lost == 30
    assert gen.LINKTYPE_ETHERNET == 1  # the pcap records are Ethernet frames

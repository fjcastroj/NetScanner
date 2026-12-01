# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interval aggregation (add-sflow-analysis task 3.3, D5, D7, D8; RF-25, RF-26)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest

from netscanner.sflow import aggregate
from netscanner.sflow.aggregate import Aggregator, interval_start
from netscanner.sflow.decode import Datagram, decode
from netscanner.store.traffic import IntervalRecord

from .sflow_lab import gen

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
SW1 = 1
SOURCE = ip_address("192.0.2.254")


def feed(agg: Aggregator, payloads: list[bytes], at: datetime) -> None:
    for payload in payloads:
        d = decode(payload)
        assert isinstance(d, Datagram)
        agg.add(SW1, d, at, SOURCE)


def close(agg: Aggregator) -> IntervalRecord:
    flushed = agg.rollover(agg.start + timedelta(seconds=agg.seconds))
    assert flushed is not None
    (record,) = flushed.records
    return record


def lab_interval(k: int = 0, top_n: int = 20) -> IntervalRecord:
    timeline = gen.Timeline()
    for j in range(k):
        timeline.interval_emissions(j)
    agg = Aggregator(60, top_n, T0)
    feed(agg, [e.payload for e in timeline.interval_emissions(k)], T0 + timedelta(seconds=5))
    return close(agg)


def test_lab_interval_matches_the_expected_values() -> None:
    record, exp = lab_interval(), gen.expected_interval(0)
    by_index = {a.if_index: a for a in record.interfaces}
    inbound = by_index[gen.IF_IN].inbound
    assert (inbound.bytes, inbound.frames, inbound.samples) == (exp.in_bytes, exp.frames, 42)
    assert inbound.variance == float(exp.variance)
    assert by_index[gen.IF_OUT].outbound.bytes == exp.in_bytes
    assert (by_index[gen.IF_IN].min_rate, by_index[gen.IF_IN].max_rate) == (256, 1024)
    senders = [t for t in record.tops if t.dimension == "sender"]
    assert [t.key for t in senders] == ["192.0.2.10", "192.0.2.11", "192.0.2.12"]
    assert {t.key: t.estimate.bytes for t in senders} == exp.senders
    protocols = {t.key: t.estimate.bytes for t in record.tops if t.dimension == "protocol"}
    assert protocols == exp.protocols
    # The counter samples of 0, 20 and 40 s: one per interface, the last one.
    assert [c.if_index for c in record.counters] == [gen.IF_IN, gen.IF_OUT]
    assert record.counters[0].sequence == 5  # third pair of counter samples
    r = record.reception
    assert (r.device_id, str(r.agent_address), r.source_address) == (SW1, gen.AGENT, SOURCE)
    assert (r.datagrams, r.sequence_gaps, r.interval_start) == (10, 0, T0)


def sample(length: int, rate: int, src: str = "192.0.2.1", inp: int = 7) -> bytes:
    packet = gen.ipv4(src, "198.51.100.1", 6, gen.tcp(51000, 443))
    frame = gen.ethernet(gen.mac(1, 1), gen.mac(0, 1), 0x0800, packet)
    rec = gen.raw_header(frame, length)
    return gen.flow_sample(seq=1, rate=rate, pool=rate, records=[rec], inp=("ifindex", inp))


def test_rf25_each_sample_with_its_own_rate() -> None:
    agg = Aggregator(60, 20, T0)
    feed(agg, [gen.datagram([sample(1000, 100), sample(1500, 400)])], T0)
    record = close(agg)
    (iface,) = [a for a in record.interfaces if a.if_index == 7]
    assert (iface.inbound.bytes, iface.inbound.frames, iface.inbound.samples) == (700_000, 500, 2)
    assert iface.inbound.variance == 100 * 99 * 1000**2 + 400 * 399 * 1500**2
    assert (iface.min_rate, iface.max_rate) == (100, 400)
    (proto,) = [t for t in record.tops if t.dimension == "protocol"]
    assert proto.key == "tcp/443"


def test_top_n_and_other() -> None:
    agg = Aggregator(60, 5, T0)
    samples = [sample(100 * (n + 1), 10, src=f"192.0.2.{n + 1}") for n in range(8)]
    feed(agg, [gen.datagram(samples)], T0)
    senders = [t for t in close(agg).tops if t.dimension == "sender"]
    assert [t.key for t in senders] == [f"192.0.2.{n}" for n in (8, 7, 6, 5, 4)] + ["other"]
    assert senders[-1].estimate.bytes == (100 + 200 + 300) * 10
    assert senders[-1].estimate.samples == 3


def test_unknown_interface_kept_by_number_and_special_ports_not_attributed() -> None:
    agg = Aggregator(60, 20, T0)
    packet = gen.ipv4("192.0.2.1", "198.51.100.1", 17, gen.udp(1, 2))
    frame = gen.ethernet(gen.mac(1, 1), gen.mac(0, 1), 0x0800, packet)
    rec = gen.raw_header(frame, 64)
    samples = [
        gen.flow_sample(seq=1, rate=2, pool=2, records=[rec], inp=("ifindex", 4242)),
        gen.flow_sample(
            seq=2, rate=2, pool=4, records=[rec], inp=("ifindex", 0), out=("discarded", 1)
        ),
        gen.flow_sample(seq=3, rate=2, pool=6, records=[rec], inp=("multiple", 2)),
    ]
    feed(agg, [gen.datagram(samples)], T0)
    record = close(agg)
    assert {a.if_index for a in record.interfaces} == {4242, gen.IF_OUT}
    sender = next(t for t in record.tops if t.dimension == "sender")
    assert sender.estimate.samples == 3  # every sample counts for the agent's tops


def test_sequence_gaps_from_dropped_datagrams() -> None:
    timeline = gen.Timeline(drop_every=3)
    agg = Aggregator(60, 20, T0)
    feed(agg, [e.payload for e in timeline.interval_emissions(0)], T0)
    assert close(agg).reception.sequence_gaps == timeline.dropped


def test_restart_is_not_a_gap() -> None:
    agg = Aggregator(60, 20, T0)
    feed(agg, [gen.datagram([], seq=5000), gen.datagram([], seq=1), gen.datagram([], seq=2)], T0)
    assert close(agg).reception.sequence_gaps == 0


def test_key_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aggregate, "KEY_LIMIT", 4)
    agg = Aggregator(60, 20, T0)
    samples = [sample(100, 1, src=f"192.0.2.{n + 1}") for n in range(5)]
    feed(agg, [gen.datagram(samples)], T0)
    record = close(agg)
    assert record.reception.key_limit
    keys = [(t.dimension, t.key) for t in record.tops]
    # sender 1 and receiver and protocol take three keys; sender 2 the fourth.
    assert ("sender", "other") in keys
    assert sum(t.estimate.samples for t in record.tops if t.dimension == "sender") == 5


def test_drops_and_intervals() -> None:
    agg = Aggregator(60, 20, T0 + timedelta(seconds=30))
    assert agg.start == T0
    agg.drop("unknown_agent")
    agg.drop("other_protocol", "netflow/9")
    assert agg.rollover(T0 + timedelta(seconds=59)) is None
    flushed = agg.rollover(T0 + timedelta(seconds=185))
    assert flushed is not None
    assert flushed.records == ()
    assert flushed.drops.counts == {("unknown_agent", ""): 1, ("other_protocol", "netflow/9"): 1}
    assert agg.start == T0 + timedelta(seconds=180)
    assert interval_start(T0 + timedelta(seconds=299), 300) == T0

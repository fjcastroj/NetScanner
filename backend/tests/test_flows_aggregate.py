# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The common flow record model and its aggregation (add-netflow-v5-input task 1.2)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import pytest

from netscanner.flows import aggregate
from netscanner.flows.aggregate import FlowAggregator
from netscanner.flows.model import FlowRecord, protocol_key
from netscanner.store.traffic import IntervalRecord

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
DEVICE = 3
EXPORTER = ip_address("10.99.0.13")
SRC, DST = ip_address("192.0.2.10"), ip_address("198.51.100.20")
IPV4 = 0x0800


def record(**kwargs: object) -> FlowRecord:
    base: dict[str, object] = {
        "bytes": 3000,
        "packets": 2,
        "basis": "sampled",
        "rate": 100,
        "input": 7,
        "output": 9,
        "ethertype": IPV4,
        "src": SRC,
        "dst": DST,
        "ip_protocol": 6,
        "src_port": 51000,
        "dst_port": 443,
    }
    return FlowRecord(**{**base, **kwargs})  # type: ignore[arg-type]


def close(records: list[FlowRecord], *, top_n: int = 20) -> IntervalRecord:
    agg = FlowAggregator(60, top_n, T0)
    reception = agg.reception(DEVICE, EXPORTER, T0 + timedelta(seconds=5), None)
    for r in records:
        reception.add(r)
    flushed = agg.rollover(T0 + timedelta(seconds=60))
    assert flushed is not None
    (out,) = flushed.records
    return out


def test_sampled_record_is_scaled_by_its_rate() -> None:
    # netflow-receiver spec: mode 1, interval 100, 2 packets and 3 000 octets.
    (iface_in, iface_out) = close([record()]).interfaces
    assert (iface_in.if_index, iface_out.if_index) == (7, 9)
    inbound = iface_in.inbound
    assert (inbound.bytes, inbound.frames, inbound.samples, inbound.flows) == (300_000, 200, 2, 0)
    assert inbound.variance == pytest.approx(100 * 99 * 3000**2 / 2)
    assert (iface_in.min_rate, iface_in.max_rate, iface_in.basis) == (100, 100, "sampled")
    assert iface_out.outbound.bytes == 300_000 and iface_out.inbound.bytes == 0


def test_one_frame_per_record_keeps_exact_integers() -> None:
    # add-sflow-analysis D5: V = N(N−1)L², the sFlow case.
    (iface, _) = close([record(bytes=1000, packets=1, rate=100)]).interfaces
    assert iface.inbound.variance == 100 * 99 * 1000**2
    assert (iface.inbound.bytes, iface.inbound.frames, iface.inbound.samples) == (100_000, 100, 1)


def test_samples_with_different_rates() -> None:
    # traffic-analysis spec, RF-25: 1000 B at 100 and 1500 B at 400.
    out = close([record(bytes=1000, packets=1, rate=100), record(bytes=1500, packets=1, rate=400)])
    inbound = out.interfaces[0].inbound
    assert (inbound.bytes, inbound.frames, inbound.samples) == (700_000, 500, 2)
    assert inbound.variance == 369_000_000_000
    assert (out.interfaces[0].min_rate, out.interfaces[0].max_rate) == (100, 400)


def test_counted_record_adds_the_device_counts() -> None:
    out = close([record(basis="counted", rate=None, bytes=8000, packets=10)])
    iface = out.interfaces[0]
    assert iface.basis == "counted"
    inbound = iface.inbound
    assert (inbound.bytes, inbound.frames, inbound.samples, inbound.flows) == (8000, 10, 0, 1)
    assert inbound.variance == 0
    assert (iface.min_rate, iface.max_rate) == (0, 0)
    sender = next(t for t in out.tops if t.dimension == "sender")
    assert (sender.key, sender.basis, sender.estimate.bytes, sender.estimate.flows) == (
        str(SRC),
        "counted",
        8000,
        1,
    )


def test_bases_are_kept_apart() -> None:
    out = close([record(basis="counted", rate=None), record(), record(basis="counted", rate=None)])
    assert [(i.if_index, i.basis) for i in out.interfaces] == [
        (7, "sampled"),
        (9, "sampled"),
        (7, "counted"),
        (9, "counted"),
    ]
    counted = next(i for i in out.interfaces if i.basis == "counted" and i.if_index == 7)
    assert (counted.inbound.bytes, counted.inbound.flows) == (6000, 2)
    senders = [(t.basis, t.estimate.bytes) for t in out.tops if t.dimension == "sender"]
    assert senders == [("sampled", 300_000), ("counted", 6000)]


def test_unattributed_interfaces_add_only_keys() -> None:
    out = close([record(input=None, output=None)])
    assert out.interfaces == ()
    assert {t.dimension for t in out.tops} == {"sender", "receiver", "protocol"}


def test_drops_count_on_the_input_interface() -> None:
    out = close([record(packets=1, drops=3), record(packets=1, drops=2, input=None)])
    assert [(i.if_index, i.drops) for i in out.interfaces] == [(7, 3), (9, 0)]


def test_top_n_and_other_per_basis() -> None:
    records = [
        record(src=ip_address(f"192.0.2.{n}"), bytes=100 * n, packets=1) for n in range(1, 5)
    ]
    out = close(records, top_n=2)
    senders = [(t.key, t.estimate.bytes) for t in out.tops if t.dimension == "sender"]
    assert senders == [("192.0.2.4", 40_000), ("192.0.2.3", 30_000), ("other", 30_000)]


def test_key_limit_counts_keys_across_bases() -> None:
    assert aggregate.KEY_LIMIT == 10_000
    agg = FlowAggregator(60, 20, T0)
    reception = agg.reception(DEVICE, EXPORTER, T0, None)
    reception.add(record(), 3)  # sender, receiver, protocol
    reception.add(record(basis="counted", rate=None, src=ip_address("192.0.2.99")), 3)
    flushed = agg.rollover(T0, force=True)
    assert flushed is not None
    (out,) = flushed.records
    assert out.reception.key_limit
    counted = [(t.dimension, t.key) for t in out.tops if t.basis == "counted"]
    assert counted == [("sender", "other"), ("receiver", "other"), ("protocol", "other")]


def test_reception_counts_datagrams_and_times() -> None:
    agg = FlowAggregator(60, 20, T0 + timedelta(seconds=10))
    assert agg.start == T0
    agg.reception(DEVICE, EXPORTER, T0 + timedelta(seconds=30), ip_address("10.99.0.1"))
    agg.reception(DEVICE, EXPORTER, T0 + timedelta(seconds=10), None)
    agg.drop("unknown_exporter", "netflow/5")
    assert agg.rollover(T0 + timedelta(seconds=59)) is None
    flushed = agg.rollover(T0 + timedelta(seconds=61))
    assert flushed is not None
    (out,) = flushed.records
    r = out.reception
    assert (r.datagrams, r.first_received_at, r.last_received_at, r.source_address) == (
        2,
        T0 + timedelta(seconds=10),
        T0 + timedelta(seconds=30),
        None,
    )
    assert flushed.drops.counts == {("unknown_exporter", "netflow/5"): 1}
    assert agg.start == T0 + timedelta(seconds=60) and agg.receptions == {}


@pytest.mark.parametrize(
    ("kwargs", "key"),
    [
        ({}, "tcp/443"),
        ({"ip_protocol": 17, "src_port": 53, "dst_port": 40000}, "udp/53"),
        ({"ip_protocol": 1, "src_port": 0, "dst_port": 0x0800}, "icmp"),
        ({"ip_protocol": 58}, "icmpv6"),
        ({"ip_protocol": 47}, "ip/47"),
        ({"ip_protocol": 6, "src_port": None}, "ip/6"),
        ({"ip_protocol": None, "src": None, "dst": None, "ethertype": 0x0806}, "ethertype/0806"),
        ({"ip_protocol": None}, None),
        ({"ethertype": None}, None),
    ],
)
def test_protocol_key(kwargs: dict[str, object], key: str | None) -> None:
    assert protocol_key(record(**kwargs)) == key


@pytest.mark.parametrize(
    "kwargs",
    [
        {"rate": None},
        {"rate": 0},
        {"packets": 0},
        {"bytes": -1},
        {"basis": "measured"},
        {"basis": "counted", "rate": None, "variance": 1.0},
        {"variance": -1.0},
        {"packets": 0, "apportioned": False},
    ],
)
def test_invalid_records(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        record(**kwargs)


# --- traffic intervals (task 1.3) ------------------------------------------------


def two_intervals() -> tuple[FlowAggregator, IntervalRecord]:
    """A reception of the interval at T0+60 holding a late part of the one at T0."""
    agg = FlowAggregator(60, 20, T0 + timedelta(seconds=60))
    reception = agg.reception(DEVICE, EXPORTER, T0 + timedelta(seconds=65), None)
    counted = record(basis="counted", rate=None, bytes=6000, packets=4)
    reception.add(counted, traffic_start=T0 + timedelta(seconds=60))
    reception.add(record(basis="counted", rate=None, bytes=3000, packets=2), traffic_start=T0)
    reception.add(counted)  # None: the reception's own interval
    flushed = agg.rollover(T0 + timedelta(seconds=120))
    assert flushed is not None
    (out,) = flushed.records
    return agg, out


def test_late_part_points_to_its_traffic_interval() -> None:
    _, out = two_intervals()
    assert out.reception.interval_start == T0 + timedelta(seconds=60)
    rows = [(i.interval_start, i.if_index, i.basis, i.inbound.bytes) for i in out.interfaces]
    assert rows == [
        (T0, 7, "counted", 3000),
        (T0, 9, "counted", 0),
        (T0 + timedelta(seconds=60), 7, "counted", 12_000),
        (T0 + timedelta(seconds=60), 9, "counted", 0),
    ]
    senders = [(t.interval_start, t.estimate.bytes) for t in out.tops if t.dimension == "sender"]
    assert senders == [(T0, 3000), (T0 + timedelta(seconds=60), 12_000)]


def test_own_interval_given_explicitly_is_the_same_part() -> None:
    _, out = two_intervals()
    own = [i for i in out.interfaces if i.interval_start == out.reception.interval_start]
    assert len(own) == 2  # interfaces 7 and 9, one part, not two


def test_traffic_interval_after_its_reception_is_refused() -> None:
    agg = FlowAggregator(60, 20, T0)
    reception = agg.reception(DEVICE, EXPORTER, T0, None)
    with pytest.raises(ValueError):
        reception.add(record(), traffic_start=T0 + timedelta(seconds=60))


def test_key_limit_counts_keys_across_traffic_intervals() -> None:
    agg = FlowAggregator(60, 20, T0 + timedelta(seconds=60))
    reception = agg.reception(DEVICE, EXPORTER, T0 + timedelta(seconds=60), None)
    reception.add(record(), 3, traffic_start=T0)  # sender, receiver, protocol
    reception.add(record(src=ip_address("192.0.2.99")), 3)
    flushed = agg.rollover(T0, force=True)
    assert flushed is not None
    (out,) = flushed.records
    assert out.reception.key_limit
    own = [(t.dimension, t.key) for t in out.tops if t.interval_start != T0]
    assert own == [("sender", "other"), ("receiver", "other"), ("protocol", "other")]


def test_without_a_traffic_interval_every_part_is_the_reception_s() -> None:
    out = close([record(), record(basis="counted", rate=None)])
    assert {i.interval_start for i in out.interfaces} == {out.reception.interval_start}
    assert {t.interval_start for t in out.tops} == {out.reception.interval_start}


def test_apportioned_parts() -> None:
    # A part of a counted flow may hold no packet after an integer split.
    part = record(basis="apportioned", rate=None, bytes=10, packets=0)
    # A part of a sampled flow keeps its basis, carries its own variance and the flag.
    sampled = record(bytes=1500, packets=1, rate=100, variance=12.5, apportioned=True)
    out = close([part, sampled])
    by_basis = {i.basis: i for i in out.interfaces if i.if_index == 7}
    assert by_basis["apportioned"].inbound.bytes == 10
    assert by_basis["apportioned"].inbound.flows == 1
    assert by_basis["sampled"].inbound.variance == 12.5
    assert by_basis["sampled"].inbound.apportioned
    assert [i.basis for i in out.interfaces] == ["sampled", "sampled", "apportioned", "apportioned"]

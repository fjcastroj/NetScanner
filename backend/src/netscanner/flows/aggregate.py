# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interval aggregation of flow records (add-netflow-v5-input D2, D7; add-sflow-analysis D5, D8).

Per reception (device, exporter address, interval), traffic interval and
basis: the bytes and frames per interface and direction, and the top N
senders, receivers and protocols with the rest in ``other``. The traffic
interval is the reception's own unless the caller places a record in another
one: a NetFlow flow exported now can hold part of an earlier interval
(add-netflow-v5-input D8). sFlow records always stay in the reception's.

- A ``sampled`` record adds ``bytes × rate`` bytes, ``packets × rate`` frames,
  ``packets`` samples and ``rate × (rate − 1) × bytes² / packets`` to the
  variance estimate V. With one frame per record (sFlow) that is ``N(N−1)L²``.
- A ``counted`` record adds its bytes and packets and one flow, with no
  variance: the device counted them.

Values of different bases are kept in separate parts, never added together.
Pure code: the caller gives the time and decides what is accepted.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from netscanner.flows.model import BASES, Address, Basis, FlowRecord, protocol_key
from netscanner.store.models import OTHER_KEY, SFLOW_ATTRIBUTION, SFLOW_DIMENSIONS
from netscanner.store.traffic import (
    CounterRecord,
    DropKey,
    Estimate,
    InterfaceAggregate,
    IntervalRecord,
    Reception,
    TopAggregate,
)

KEY_LIMIT = 10_000  # distinct keys per reception, across its parts (add-sflow-analysis D8)


def interval_start(when: datetime, seconds: int) -> datetime:
    epoch = int(when.timestamp())
    return datetime.fromtimestamp(epoch - epoch % seconds, tz=UTC)


@dataclass
class Sum:
    bytes: int = 0
    frames: int = 0
    samples: int = 0
    flows: int = 0
    variance: int | float = 0
    min_rate: int = 0
    max_rate: int = 0
    apportioned: bool = False

    def add(self, record: FlowRecord) -> None:
        if record.basis != "sampled":
            self.bytes += record.bytes
            self.frames += record.packets
            self.flows += 1
            return
        rate = record.rate
        assert rate is not None  # noqa: S101 - checked by FlowRecord
        self.bytes += record.bytes * rate
        self.frames += record.packets * rate
        self.samples += record.packets
        if record.variance is not None:
            self.variance += record.variance
        else:
            term = rate * (rate - 1) * record.bytes * record.bytes
            # Exact integers for one frame per record, as sFlow always gives.
            self.variance += term if record.packets == 1 else term / record.packets
        self.apportioned = self.apportioned or record.apportioned
        self.min_rate = rate if not self.min_rate else min(self.min_rate, rate)
        self.max_rate = max(self.max_rate, rate)

    def merge(self, other: Sum) -> None:
        self.bytes += other.bytes
        self.frames += other.frames
        self.samples += other.samples
        self.flows += other.flows
        self.variance += other.variance
        self.apportioned = self.apportioned or other.apportioned
        if other.max_rate:
            self.min_rate = (
                other.min_rate if not self.min_rate else min(self.min_rate, other.min_rate)
            )
            self.max_rate = max(self.max_rate, other.max_rate)

    def used(self) -> bool:
        return bool(self.samples or self.flows or self.bytes)

    def estimate(self) -> Estimate:
        return Estimate(
            self.bytes, self.frames, self.samples, float(self.variance), self.flows,
            self.apportioned,
        )  # fmt: skip


@dataclass
class _Interface:
    inbound: Sum = field(default_factory=Sum)
    outbound: Sum = field(default_factory=Sum)
    drops: int = 0


@dataclass
class Part:
    """What the records of one basis add to a reception."""

    interfaces: dict[int, _Interface] = field(default_factory=dict)
    tops: dict[str, dict[str, Sum]] = field(
        default_factory=lambda: {d: {} for d in SFLOW_DIMENSIONS}
    )
    others: dict[str, Sum] = field(default_factory=lambda: {d: Sum() for d in SFLOW_DIMENSIONS})

    def interface(self, if_index: int) -> _Interface:
        found = self.interfaces.get(if_index)
        if found is None:
            found = self.interfaces[if_index] = _Interface()
        return found


@dataclass
class ReceptionInterval:
    """One device and exporter address in one interval: the reception record to be."""

    device_id: int
    address: Address
    first: datetime
    last: datetime
    source: Address | None = None
    datagrams: int = 0
    sequence_gaps: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    parts: dict[tuple[datetime | None, Basis], Part] = field(default_factory=dict)
    keys: int = 0
    key_limit: bool = False
    counters: dict[int, CounterRecord] = field(default_factory=dict)
    interval: datetime | None = None  # the reception's own interval, if known
    # add-netflow-v5-input D5, D8, D10
    protocol: str = "sflow/5"
    listen_port: int | None = None
    attribution_method: str = SFLOW_ATTRIBUTION
    attribution_evidence: Mapping[str, Any] = field(default_factory=dict)
    flows: int = 0
    lost_flows: int = 0
    out_of_order: int = 0
    exporter_restarts: int = 0
    clock_offset_ms: int | None = None
    assignment_mismatch: int = 0

    def clock_offset(self, offset_ms: int) -> None:
        """Keep the largest absolute clock offset of the exporter (D8)."""
        if self.clock_offset_ms is None or abs(offset_ms) > abs(self.clock_offset_ms):
            self.clock_offset_ms = offset_ms

    def received(self, at: datetime, source: Address | None) -> None:
        self.datagrams += 1
        self.first = min(self.first, at)
        self.last = max(self.last, at)
        self.source = source

    def _part(self, traffic_start: datetime | None, basis: Basis) -> Part:
        found = self.parts.get((traffic_start, basis))
        if found is None:
            found = self.parts[(traffic_start, basis)] = Part()
        return found

    def _top(self, part: Part, dimension: str, key: str, record: FlowRecord, limit: int) -> None:
        bucket = part.tops[dimension].get(key)
        if bucket is None:
            if self.keys >= limit:
                self.key_limit = True
                part.others[dimension].add(record)
                return
            bucket = part.tops[dimension][key] = Sum()
            self.keys += 1
        bucket.add(record)

    def add(
        self,
        record: FlowRecord,
        key_limit: int = KEY_LIMIT,
        traffic_start: datetime | None = None,
    ) -> None:
        """Add a record to the traffic interval ``traffic_start`` (None: the reception's).

        A traffic interval is the reception's own or an earlier one: a flow is
        exported after it happened, never before.
        """
        if traffic_start is not None and self.interval is not None:
            if traffic_start > self.interval:
                raise ValueError("a traffic interval cannot be later than its reception")
            if traffic_start == self.interval:
                traffic_start = None
        part = self._part(traffic_start, record.basis)
        if record.input is not None:
            found = part.interface(record.input)
            found.inbound.add(record)
            found.drops += record.drops
        if record.output is not None:
            part.interface(record.output).outbound.add(record)
        if record.src is not None and record.dst is not None:
            self._top(part, "sender", str(record.src), record, key_limit)
            self._top(part, "receiver", str(record.dst), record, key_limit)
        key = protocol_key(record)
        if key is not None:
            self._top(part, "protocol", key, record, key_limit)

    def record(self, start: datetime, seconds: int, top_n: int) -> IntervalRecord:
        interfaces = []
        tops = []
        order = {basis: n for n, basis in enumerate(BASES)}
        keyed = [(traffic or start, basis, part) for (traffic, basis), part in self.parts.items()]
        keyed.sort(key=lambda kv: (kv[0], order[kv[1]]))
        for traffic, basis, part in keyed:
            interfaces += _interfaces(part, basis, traffic)
            tops += _tops(part, basis, traffic, top_n)
        reception = Reception(
            device_id=self.device_id,
            agent_address=self.address,
            interval_start=start,
            interval_seconds=seconds,
            datagrams=self.datagrams,
            first_received_at=self.first,
            last_received_at=self.last,
            source_address=self.source,
            sequence_gaps=self.sequence_gaps,
            skipped=dict(self.skipped),
            key_limit=self.key_limit,
            protocol=self.protocol,
            listen_port=self.listen_port,
            attribution_method=self.attribution_method,
            attribution_evidence=dict(self.attribution_evidence),
            flows=self.flows,
            lost_flows=self.lost_flows,
            out_of_order=self.out_of_order,
            exporter_restarts=self.exporter_restarts,
            clock_offset_ms=self.clock_offset_ms,
            assignment_mismatch=self.assignment_mismatch,
        )
        counters = tuple(c for _, c in sorted(self.counters.items()))
        return IntervalRecord(reception, tuple(interfaces), tuple(tops), counters)


def _interfaces(part: Part, basis: Basis, traffic: datetime) -> list[InterfaceAggregate]:
    out = []
    for if_index, i in sorted(part.interfaces.items()):
        rated = [s for s in (i.inbound, i.outbound) if s.max_rate]
        out.append(
            InterfaceAggregate(
                if_index,
                i.inbound.estimate(),
                i.outbound.estimate(),
                min((s.min_rate for s in rated), default=0),
                max((s.max_rate for s in rated), default=0),
                i.drops,
                basis,
                traffic,
            )
        )
    return out


def _tops(part: Part, basis: Basis, traffic: datetime, top_n: int) -> list[TopAggregate]:
    out = []
    for dimension in SFLOW_DIMENSIONS:
        ranked = sorted(part.tops[dimension].items(), key=lambda kv: (-kv[1].bytes, kv[0]))
        other = Sum()
        other.merge(part.others[dimension])
        for n, (key, total) in enumerate(ranked):
            if n < top_n and key != OTHER_KEY:
                out.append(
                    TopAggregate(
                        dimension,
                        key,
                        total.estimate(),
                        total.min_rate,
                        total.max_rate,
                        basis,
                        traffic,
                    )
                )
            else:
                other.merge(total)
        if other.used():
            out.append(
                TopAggregate(
                    dimension,
                    OTHER_KEY,
                    other.estimate(),
                    other.min_rate,
                    other.max_rate,
                    basis,
                    traffic,
                )
            )
    return out


@dataclass(frozen=True)
class IntervalDrops:
    interval_start: datetime
    interval_seconds: int
    counts: dict[tuple[str, str], int]


@dataclass(frozen=True)
class Flushed:
    """What one interval leaves to store: its records and its drop counts."""

    records: tuple[IntervalRecord, ...]
    drops: IntervalDrops


class FlowAggregator:
    """Receptions of the current interval, and the drops counted in it."""

    def __init__(self, interval_seconds: int, top_n: int, now: datetime) -> None:
        self.seconds = interval_seconds
        self.top_n = top_n
        self.start = interval_start(now, interval_seconds)
        self.receptions: dict[tuple[int, str, Address, int | None], ReceptionInterval] = {}
        self.drops: Counter[DropKey] = Counter()

    def reception(
        self,
        device_id: int,
        address: Address,
        received_at: datetime,
        source: Address | None,
        *,
        protocol: str = "sflow/5",
        listen_port: int | None = None,
        attribution_method: str = SFLOW_ATTRIBUTION,
        attribution_evidence: Mapping[str, Any] | None = None,
    ) -> ReceptionInterval:
        """The reception of a datagram just accepted, counted as received.

        One per device, protocol, exporter address and listen port (NetFlow);
        sFlow receptions have no listen port.
        """
        key = (device_id, protocol, address, listen_port)
        found = self.receptions.get(key)
        if found is None:
            found = self.receptions[key] = ReceptionInterval(
                device_id,
                address,
                received_at,
                received_at,
                interval=self.start,
                protocol=protocol,
                listen_port=listen_port,
                attribution_method=attribution_method,
                attribution_evidence=dict(attribution_evidence or {}),
            )
        found.received(received_at, source)
        return found

    def rollover(self, now: datetime, *, force: bool = False) -> Flushed | None:
        """Close the current interval if ``now`` is past it, or at once with ``force``."""
        if not force and now < self.start + timedelta(seconds=self.seconds):
            return None
        flushed = Flushed(
            tuple(r.record(self.start, self.seconds, self.top_n) for r in self.receptions.values()),
            IntervalDrops(self.start, self.seconds, dict(self.drops)),
        )
        self.start = interval_start(now, self.seconds)
        self.receptions = {}
        self.drops = Counter()
        return flushed

    def drop(self, reason: str, protocol: str = "", port: int | None = None) -> None:
        """Count a dropped datagram; NetFlow drops carry their listen port (D4)."""
        self.drops[(reason, protocol) if port is None else (reason, protocol, port)] += 1

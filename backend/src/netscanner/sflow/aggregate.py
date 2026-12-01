# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interval aggregation of accepted sFlow datagrams (design D5, D7, D8).

Per agent and interval: estimated bytes and frames per interface and
direction, each sample scaled by its **own** sampling rate, with the variance
estimate ``Σ N(N−1)L²``; the top N senders, receivers and protocols with the
rest in ``other``; the last counter sample of each interface; and the
datagrams, sequence gaps and skipped items of the reception record. Drops
are counted per interval and reason. Pure code: the caller gives the time.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from netscanner.sflow.decode import ICMP, ICMPV6, TCP, UDP, Address, Datagram, FlowSample
from netscanner.store.models import IF_INDEX_MAX, OTHER_KEY, SFLOW_DIMENSIONS
from netscanner.store.traffic import (
    CounterRecord,
    Estimate,
    InterfaceAggregate,
    IntervalRecord,
    Reception,
    TopAggregate,
)

KEY_LIMIT = 10_000  # distinct keys per agent and interval (D8)
SEQUENCE_RESTART = 1000  # a sequence this far below the last one is a restart
MAX_GAP = 1_000_000  # larger jumps are restarts, not losses


def interval_start(when: datetime, seconds: int) -> datetime:
    epoch = int(when.timestamp())
    return datetime.fromtimestamp(epoch - epoch % seconds, tz=UTC)


def protocol_key(sample: FlowSample) -> str | None:
    """``tcp/<lower port>``, ``udp/…``, ``icmp``, ``icmpv6``, ``ip/<n>`` or ``ethertype/<hex>``."""
    p = sample.packet
    if p is None:
        return None
    if p.ip_protocol is None:
        return None if p.src is not None else f"ethertype/{p.ethertype:04x}"
    if p.ip_protocol in (TCP, UDP) and p.src_port is not None and p.dst_port is not None:
        name = "tcp" if p.ip_protocol == TCP else "udp"
        return f"{name}/{min(p.src_port, p.dst_port)}"
    if p.ip_protocol == ICMP:
        return "icmp"
    if p.ip_protocol == ICMPV6:
        return "icmpv6"
    return f"ip/{p.ip_protocol}"


@dataclass
class _Sum:
    bytes: int = 0
    frames: int = 0
    samples: int = 0
    variance: int = 0
    min_rate: int = 0
    max_rate: int = 0

    def add(self, length: int, rate: int) -> None:
        self.bytes += length * rate
        self.frames += rate
        self.samples += 1
        self.variance += rate * (rate - 1) * length * length
        self.min_rate = rate if not self.min_rate else min(self.min_rate, rate)
        self.max_rate = max(self.max_rate, rate)

    def merge(self, other: _Sum) -> None:
        self.bytes += other.bytes
        self.frames += other.frames
        self.samples += other.samples
        self.variance += other.variance
        if other.samples:
            self.min_rate = (
                other.min_rate if not self.min_rate else min(self.min_rate, other.min_rate)
            )
            self.max_rate = max(self.max_rate, other.max_rate)

    def estimate(self) -> Estimate:
        return Estimate(self.bytes, self.frames, self.samples, float(self.variance))


@dataclass
class _Interface:
    inbound: _Sum = field(default_factory=_Sum)
    outbound: _Sum = field(default_factory=_Sum)
    drops: int = 0


@dataclass
class _AgentInterval:
    device_id: int
    agent: Address
    first: datetime
    last: datetime
    source: Address | None = None
    datagrams: int = 0
    sequence_gaps: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    interfaces: dict[int, _Interface] = field(default_factory=dict)
    tops: dict[str, dict[str, _Sum]] = field(
        default_factory=lambda: {d: {} for d in SFLOW_DIMENSIONS}
    )
    others: dict[str, _Sum] = field(default_factory=lambda: {d: _Sum() for d in SFLOW_DIMENSIONS})
    keys: int = 0
    key_limit: bool = False
    counters: dict[int, CounterRecord] = field(default_factory=dict)

    def _interface(self, if_index: int) -> _Interface:
        found = self.interfaces.get(if_index)
        if found is None:
            found = self.interfaces[if_index] = _Interface()
        return found

    def _top(self, dimension: str, key: str, length: int, rate: int) -> None:
        bucket = self.tops[dimension].get(key)
        if bucket is None:
            if self.keys >= KEY_LIMIT:
                self.key_limit = True
                self.others[dimension].add(length, rate)
                return
            bucket = self.tops[dimension][key] = _Sum()
            self.keys += 1
        bucket.add(length, rate)

    def add_flow(self, sample: FlowSample) -> None:
        if sample.frame_length is None:
            self.skipped["no_raw_header"] += 1
            return
        length, rate = sample.frame_length, sample.sampling_rate
        if sample.input.kind == "ifindex" and sample.input.value <= IF_INDEX_MAX:
            self._interface(sample.input.value).inbound.add(length, rate)
            self._interface(sample.input.value).drops += sample.drops
        if sample.output.kind == "ifindex" and sample.output.value <= IF_INDEX_MAX:
            self._interface(sample.output.value).outbound.add(length, rate)
        packet = sample.packet
        if packet is not None and packet.src is not None and packet.dst is not None:
            self._top("sender", str(packet.src), length, rate)
            self._top("receiver", str(packet.dst), length, rate)
        key = protocol_key(sample)
        if key is not None:
            self._top("protocol", key, length, rate)

    def record(self, start: datetime, seconds: int, top_n: int) -> IntervalRecord:
        interfaces = []
        for if_index, i in sorted(self.interfaces.items()):
            rates = [s for s in (i.inbound, i.outbound) if s.samples]
            interfaces.append(
                InterfaceAggregate(
                    if_index,
                    i.inbound.estimate(),
                    i.outbound.estimate(),
                    min(s.min_rate for s in rates),
                    max(s.max_rate for s in rates),
                    i.drops,
                )
            )
        tops = []
        for dimension in SFLOW_DIMENSIONS:
            ranked = sorted(self.tops[dimension].items(), key=lambda kv: (-kv[1].bytes, kv[0]))
            other = _Sum()
            other.merge(self.others[dimension])
            for n, (key, total) in enumerate(ranked):
                if n < top_n and key != OTHER_KEY:
                    tops.append(
                        TopAggregate(
                            dimension, key, total.estimate(), total.min_rate, total.max_rate
                        )
                    )
                else:
                    other.merge(total)
            if other.samples:
                tops.append(
                    TopAggregate(
                        dimension, OTHER_KEY, other.estimate(), other.min_rate, other.max_rate
                    )
                )
        reception = Reception(
            device_id=self.device_id,
            agent_address=self.agent,
            interval_start=start,
            interval_seconds=seconds,
            datagrams=self.datagrams,
            first_received_at=self.first,
            last_received_at=self.last,
            source_address=self.source,
            sequence_gaps=self.sequence_gaps,
            skipped=dict(self.skipped),
            key_limit=self.key_limit,
        )
        counters = tuple(c for _, c in sorted(self.counters.items()))
        return IntervalRecord(reception, tuple(interfaces), tuple(tops), counters)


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


class Aggregator:
    def __init__(self, interval_seconds: int, top_n: int, now: datetime) -> None:
        self.seconds = interval_seconds
        self.top_n = top_n
        self.start = interval_start(now, interval_seconds)
        self.agents: dict[tuple[int, Address], _AgentInterval] = {}
        self.drops: Counter[tuple[str, str]] = Counter()
        self.sequences: dict[tuple[Address, int], int] = {}

    def rollover(self, now: datetime, *, force: bool = False) -> Flushed | None:
        """Close the current interval if ``now`` is past it, or at once with ``force``."""
        if not force and now < self.start + timedelta(seconds=self.seconds):
            return None
        flushed = Flushed(
            tuple(a.record(self.start, self.seconds, self.top_n) for a in self.agents.values()),
            IntervalDrops(self.start, self.seconds, dict(self.drops)),
        )
        self.start = interval_start(now, self.seconds)
        self.agents = {}
        self.drops = Counter()
        return flushed

    def drop(self, reason: str, protocol: str = "") -> None:
        self.drops[(reason, protocol)] += 1

    def _gap(self, d: Datagram) -> int:
        key = (d.agent, d.sub_agent_id)
        last = self.sequences.get(key)
        self.sequences[key] = d.sequence if last is None else last
        if last is None:
            return 0
        if d.sequence > last:
            self.sequences[key] = d.sequence
            missing = d.sequence - last - 1
            return missing if missing <= MAX_GAP else 0
        if d.sequence + SEQUENCE_RESTART < last:
            self.sequences[key] = d.sequence  # the agent restarted
        return 0

    def add(
        self,
        device_id: int,
        datagram: Datagram,
        received_at: datetime,
        source: Address | None,
    ) -> None:
        key = (device_id, datagram.agent)
        agent = self.agents.get(key)
        if agent is None:
            agent = self.agents[key] = _AgentInterval(
                device_id, datagram.agent, received_at, received_at
            )
        agent.datagrams += 1
        agent.first = min(agent.first, received_at)
        agent.last = max(agent.last, received_at)
        agent.source = source
        agent.sequence_gaps += self._gap(datagram)
        agent.skipped.update(datagram.skipped)
        for sample in datagram.flow_samples:
            agent.add_flow(sample)
        for sample in datagram.counter_samples:
            c = sample.counters
            if c is None or not 1 <= c.if_index <= IF_INDEX_MAX:
                continue
            agent.counters[c.if_index] = CounterRecord(
                if_index=c.if_index,
                received_at=received_at,
                sequence=sample.sequence,
                if_speed=c.if_speed,
                in_octets=c.in_octets,
                out_octets=c.out_octets,
                in_errors=c.in_errors,
                out_errors=c.out_errors,
                in_discards=c.in_discards,
                out_discards=c.out_discards,
                if_status=c.status & 0x3,
            )

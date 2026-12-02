# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interval aggregation of accepted sFlow datagrams (design D5, D7, D8).

The sFlow side of the common flow aggregation (add-netflow-v5-input D2): each
flow sample becomes a ``sampled`` flow record of one frame at the sample's
**own** sampling rate, so the estimates and the variance ``Σ N(N−1)L²`` are
those of add-sflow-analysis D5. What only sFlow has stays here: the datagram
sequence gaps, the samples and records skipped, and the last counter sample
of each interface. Pure code: the caller gives the time.
"""

from __future__ import annotations

from datetime import datetime

from netscanner.flows.aggregate import (
    FlowAggregator,
    Flushed,
    IntervalDrops,
    ReceptionInterval,
    interval_start,
)
from netscanner.flows.model import FlowRecord
from netscanner.sflow.decode import Address, Datagram, FlowSample, Port
from netscanner.store.models import IF_INDEX_MAX
from netscanner.store.traffic import CounterRecord

__all__ = [
    "KEY_LIMIT",
    "Aggregator",
    "Flushed",
    "IntervalDrops",
    "flow_record",
    "interval_start",
]

KEY_LIMIT = 10_000  # distinct keys per agent and interval (D8)
MISMATCH_PORTS = "assignment_mismatch_ports"
SEQUENCE_RESTART = 1000  # a sequence this far below the last one is a restart
MAX_GAP = 1_000_000  # larger jumps are restarts, not losses


def _attributable(port: Port) -> int | None:
    """The ``ifIndex`` a sample's input or output may be attributed to (RF-24)."""
    return port.value if port.kind == "ifindex" and port.value <= IF_INDEX_MAX else None


def flow_record(sample: FlowSample) -> FlowRecord | None:
    """The flow record of one flow sample; None without a raw packet header."""
    if sample.frame_length is None:
        return None
    packet = sample.packet
    return FlowRecord(
        bytes=sample.frame_length,
        packets=1,
        basis="sampled",
        rate=sample.sampling_rate,
        input=_attributable(sample.input),
        output=_attributable(sample.output),
        ethertype=packet.ethertype if packet is not None else None,
        src=packet.src if packet is not None else None,
        dst=packet.dst if packet is not None else None,
        ip_protocol=packet.ip_protocol if packet is not None else None,
        src_port=packet.src_port if packet is not None else None,
        dst_port=packet.dst_port if packet is not None else None,
        drops=sample.drops,
    )


class Aggregator(FlowAggregator):
    def __init__(self, interval_seconds: int, top_n: int, now: datetime) -> None:
        super().__init__(interval_seconds, top_n, now)
        self.sequences: dict[tuple[Address, int], int] = {}

    @property
    def agents(self) -> dict[tuple[int, str, Address, int | None], ReceptionInterval]:
        """The receptions of the current interval, one per agent of a device."""
        return self.receptions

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
        *,
        mismatch_port: int | None = None,
    ) -> None:
        agent = self.reception(device_id, datagram.agent, received_at, source)
        if mismatch_port is not None:
            # A port assigned to another device (add-netflow-v5-input D5): counted,
            # with the port in the evidence of the (observed) agent attribution.
            agent.assignment_mismatch += 1
            ports = agent.attribution_evidence.setdefault(MISMATCH_PORTS, {})
            ports[str(mismatch_port)] = ports.get(str(mismatch_port), 0) + 1
        agent.sequence_gaps += self._gap(datagram)
        agent.skipped.update(datagram.skipped)
        for sample in datagram.flow_samples:
            record = flow_record(sample)
            if record is None:
                agent.skipped["no_raw_header"] += 1
                continue
            agent.add(record, KEY_LIMIT)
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

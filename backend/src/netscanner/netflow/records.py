# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow v5 records as common flow records (add-netflow-v5-input D6, D8, D9, D10).

Sampling comes from each datagram's own header: an interval N of 0 or 1 means
the octets and packets are the exporter's counts; N of 2 or more scales them
by N, and a mode of 0 or 3 with such an N is counted as
``sampling_mode_unknown``. Each record is placed in the traffic intervals its
span covers (``timing.place``):

- unsampled, inside one interval: ``counted`` (observed);
- unsampled, across boundaries: ``apportioned`` parts (inferred);
- sampled: ``sampled`` (inferred), and a part of a flow across boundaries keeps
  that basis, is flagged ``apportioned`` and carries its share of the variance,
  f² × N(N−1)·octets²/packets for a share f of the octets.

The 16-bit ``ifIndex`` 0 is attributed to no interface (D9). Pure code.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from netscanner.flows.aggregate import FlowAggregator, ReceptionInterval
from netscanner.flows.model import FlowRecord
from netscanner.netflow.decode import Datagram, Record
from netscanner.netflow.sequence import SequenceTracker
from netscanner.netflow.timing import clock_offset_ms, place
from netscanner.sflow.decode import Address

IPV4 = 0x0800
KNOWN_MODES = (1, 2)


@dataclass
class Converted:
    parts: list[tuple[datetime, FlowRecord]] = field(default_factory=list)
    counts: Counter[str] = field(default_factory=Counter)


def _interface(value: int) -> int | None:
    return value or None


def _flow(rec: Record, octets: int, packets: int, **kwargs: object) -> FlowRecord:
    return FlowRecord(
        bytes=octets,
        packets=packets,
        input=_interface(rec.input),
        output=_interface(rec.output),
        ethertype=IPV4,
        src=rec.src,
        dst=rec.dst,
        ip_protocol=rec.protocol,
        src_port=rec.src_port,
        dst_port=rec.dst_port,
        **kwargs,  # type: ignore[arg-type]
    )


def convert(
    datagram: Datagram,
    received_at: datetime,
    *,
    interval_seconds: int,
    active_timeout_seconds: int,
) -> Converted:
    out = Converted()
    out.counts.update(datagram.skipped)
    header = datagram.header
    rate = header.sampling_interval if header.sampling_interval >= 2 else None
    if rate is not None and header.sampling_mode not in KNOWN_MODES:
        out.counts["sampling_mode_unknown"] += 1
    for rec in datagram.records:
        placement = place(
            first=rec.first,
            last=rec.last,
            sys_uptime=header.sys_uptime,
            received_at=received_at,
            octets=rec.octets,
            packets=rec.packets,
            interval_seconds=interval_seconds,
            active_timeout_seconds=active_timeout_seconds,
        )
        if placement.flag is not None:
            out.counts[placement.flag] += 1
        for part in placement.parts:
            if rate is None:
                basis = "counted" if placement.whole else "apportioned"
                out.parts.append(
                    (part.interval_start, _flow(rec, part.octets, part.packets, basis=basis))
                )
                continue
            if placement.whole:
                record = _flow(rec, part.octets, part.packets, basis="sampled", rate=rate)
            else:
                share = part.octets / rec.octets if rec.octets else 0.0
                variance = share * share * rate * (rate - 1) * rec.octets * rec.octets / rec.packets
                record = _flow(
                    rec,
                    part.octets,
                    part.packets,
                    basis="sampled",
                    rate=rate,
                    variance=variance,
                    apportioned=True,
                )
            out.parts.append((part.interval_start, record))
    return out


def add_datagram(
    aggregator: FlowAggregator,
    tracker: SequenceTracker,
    datagram: Datagram,
    *,
    device_id: int,
    exporter: Address,
    port: int,
    method: str,
    evidence: dict[str, object],
    received_at: datetime,
    source: Address | None,
    active_timeout_seconds: int,
    key_limit: int,
) -> ReceptionInterval:
    """Add one accepted NetFlow v5 datagram to its reception of the current interval."""
    reception = aggregator.reception(
        device_id,
        exporter,
        received_at,
        source,
        protocol="netflow/5",
        listen_port=port,
        attribution_method=method,
        attribution_evidence=evidence,
    )
    header = datagram.header
    outcome = tracker.observe(
        (device_id, port, header.engine_type, header.engine_id),
        header.flow_sequence,
        header.count,
        header.sys_uptime,
    )
    reception.lost_flows = max(0, reception.lost_flows + outcome.lost)
    reception.out_of_order += outcome.out_of_order
    reception.exporter_restarts += outcome.restart
    reception.clock_offset(clock_offset_ms(header.unix_secs, header.unix_nsecs, received_at))
    reception.flows += len(datagram.records)
    converted = convert(
        datagram,
        received_at,
        interval_seconds=aggregator.seconds,
        active_timeout_seconds=active_timeout_seconds,
    )
    reception.skipped.update(converted.counts)
    for traffic_start, record in converted.parts:
        # A part can never be later than its reception: flows are exported after they end.
        start = min(traffic_start, aggregator.start)
        reception.add(record, key_limit, start)
    return reception

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Coherence of NetFlow bytes with SNMP-polled counters (add-netflow-v5-input D12).

Run by the author as ``python -m netscanner.sflow.coherence --source netflow
--counters snmp``, read-only. Per device, interface, direction and final
(not provisional) interval t:

- Ê: the NetFlow bytes of t, every part summed;
- Ĉ: the octet increase of the interface over t, integrated from the polling
  rates (``netscanner.polling.rates``: wraps, restarts and unreliable 32-bit
  counters handled there) over the part of each polling pair inside t;
- e = (Ê − Ĉ) / Ĉ, and e₂ = (Ê + 18·P − Ĉ) / Ĉ with P the NetFlow packets of t,
  because NetFlow v5 counts Layer 3 bytes and interface counters count frames
  (Ethernet header and FCS: 18 bytes);
- for sampled values, the 95 % bound b = 1.96·√V / Ê.

Rows are left out, and counted, when: the interface is not polled
(``no_polling``), polling rates cover less than 90 % of t
(``incomplete_counters``), a polling pair overlapping t is an agent restart or
a counter discontinuity (``counter_restart``), Ĉ is 0 (``zero_increase``), or t
is provisional (``provisional``).

How to read it on a firewall (D12): NetFlow is expected a little below the
counters (the firewall's own traffic, denied packets, non-IP frames); a large
negative error on one interface points to encapsulation (IPsec) or partial
export; a ratio Ê/Ĉ stable near 1/N refutes hypothesis NF1 (a header that
declares no sampling while the device samples); positive errors beyond a few
percent point to a wrong ifIndex mapping (NF2) or attribution (D5).

The output identifies devices, interfaces and intervals by sequence numbers
only, never by name, address, ifIndex, time or byte count.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter as Tally
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.polling.rates import RateGap, RatePoint, rate_series
from netscanner.polling.series import to_sample
from netscanner.store import polling as polling_store
from netscanner.traffic.estimates import Z95, Value
from netscanner.traffic.reading import Provisional, load_interface_rows

DIRECTIONS = ("in", "out")
L2_OVERHEAD = 18  # Ethernet header and FCS per frame, which NetFlow v5 does not count
MIN_COVERAGE = 0.9
WITHIN = 0.05  # |e₂| within 5 % counts as agreeing for counted values
RESTART_REASONS = frozenset({"agent_restart", "counter_discontinuity", "counter_width_changed"})
LEFT_OUT = (
    "no_polling",
    "incomplete_counters",
    "counter_restart",
    "zero_increase",
    "provisional",
)


@dataclass
class NetflowInterval:
    device_id: int
    if_index: int
    interface_id: int | None
    start: datetime
    seconds: int
    inbound: Value = field(default_factory=Value)
    outbound: Value = field(default_factory=Value)


@dataclass(frozen=True)
class Row:
    device: int
    interface: int
    direction: str
    interval: int | None  # None for the whole-range row
    flows: int
    error: float
    l2_error: float
    bound: float | None  # sampled values only


@dataclass
class Report:
    rows: list[Row] = field(default_factory=list)
    totals: list[Row] = field(default_factory=list)
    left_out: Tally[str] = field(default_factory=Tally)


def counter_increase(
    series: list[RatePoint | RateGap], start: datetime, seconds: int, direction: str
) -> tuple[float, float, bool]:
    """Octets over [start, start + seconds) from the polling pairs, the share of the
    interval they cover, and whether a restart or discontinuity overlaps it."""
    end = start + timedelta(seconds=seconds)
    octets, covered, restarted = 0.0, 0.0, False
    for item in series:
        overlap = (min(end, item.end) - max(start, item.start)).total_seconds()
        if overlap <= 0:
            continue
        if isinstance(item, RateGap):
            restarted = restarted or item.reason in RESTART_REASONS
            continue
        rate = item.in_octets if direction == "in" else item.out_octets
        if rate.increment is None or "unreliable" in rate.flags or item.interval_s <= 0:
            continue
        octets += rate.increment * overlap / item.interval_s
        covered += overlap
    return octets, covered / seconds, restarted


def _bound(estimate: int, variance: float, samples: int) -> float | None:
    if not samples or estimate <= 0:
        return None
    return Z95 * math.sqrt(variance) / estimate


def compare(
    intervals: list[NetflowInterval],
    series: dict[int, list[RatePoint | RateGap]],
    provisional: Provisional,
) -> Report:
    """Pure: rows, whole-range rows and left-out counts. ``series`` by interface id."""
    report = Report()
    device_numbers = {d: n for n, d in enumerate(sorted({i.device_id for i in intervals}), 1)}
    interval_numbers = {t: n for n, t in enumerate(sorted({i.start for i in intervals}), 1)}
    interface_numbers: dict[tuple[int, int], int] = {}
    for device in sorted(device_numbers):
        indexes = sorted({i.if_index for i in intervals if i.device_id == device})
        interface_numbers.update({(device, x): n for n, x in enumerate(indexes, 1)})
    by_interface: dict[tuple[int, int], list[NetflowInterval]] = defaultdict(list)
    for i in intervals:
        by_interface[(i.device_id, i.if_index)].append(i)
    for key in sorted(by_interface):
        rows = sorted(by_interface[key], key=lambda i: i.start)
        for direction in DIRECTIONS:
            sum_e, sum_c, sum_p, sum_v, sum_samples, sum_flows, compared = 0, 0.0, 0, 0.0, 0, 0, 0
            for i in rows:
                value = (i.inbound if direction == "in" else i.outbound).total()
                if not value.bytes and not value.flows:
                    continue
                if provisional(i.start, i.seconds):
                    report.left_out["provisional"] += 1
                    continue
                polled = series.get(i.interface_id) if i.interface_id is not None else None
                if not polled:
                    report.left_out["no_polling"] += 1
                    continue
                increase, coverage, restarted = counter_increase(
                    polled, i.start, i.seconds, direction
                )
                if restarted:
                    report.left_out["counter_restart"] += 1
                    continue
                if coverage < MIN_COVERAGE:
                    report.left_out["incomplete_counters"] += 1
                    continue
                if increase <= 0:
                    report.left_out["zero_increase"] += 1
                    continue
                report.rows.append(
                    Row(
                        device_numbers[i.device_id],
                        interface_numbers[key],
                        direction,
                        interval_numbers[i.start],
                        value.flows,
                        (value.bytes - increase) / increase,
                        (value.bytes + L2_OVERHEAD * value.frames - increase) / increase,
                        _bound(value.bytes, value.variance, value.samples),
                    )
                )
                compared += 1
                sum_e += value.bytes
                sum_c += increase
                sum_p += value.frames
                sum_v += value.variance
                sum_samples += value.samples
                sum_flows += value.flows
            if compared and sum_c > 0:
                report.totals.append(
                    Row(
                        device_numbers[key[0]],
                        interface_numbers[key],
                        direction,
                        None,
                        sum_flows,
                        (sum_e - sum_c) / sum_c,
                        (sum_e + L2_OVERHEAD * sum_p - sum_c) / sum_c,
                        _bound(sum_e, sum_v, sum_samples),
                    )
                )
    return report


def _pct(value: float | None, signed: bool = True) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:+.1f}%" if signed else f"{value * 100:.1f}%"


def _line(kind: str, row: Row) -> str:
    where = "all" if row.interval is None else f"interval {row.interval}"
    return (
        f"{kind} device {row.device} interface {row.interface} {row.direction} {where}:"
        f" flows {row.flows} error {_pct(row.error)} l2_error {_pct(row.l2_error)}"
        f" bound {_pct(row.bound, signed=False)}"
    )


def _within(row: Row) -> bool:
    limit = row.bound if row.bound is not None else WITHIN
    return abs(row.l2_error) <= limit


def render(report: Report) -> str:
    lines = [_line("row", r) for r in report.rows]
    lines += [_line("total", r) for r in report.totals]
    for direction in DIRECTIONS:
        rows = [r for r in report.rows if r.direction == direction]
        median = statistics.median(r.error for r in rows) if rows else None
        median_l2 = statistics.median(r.l2_error for r in rows) if rows else None
        lines.append(
            f"summary {direction}: compared {len(rows)}, within {sum(map(_within, rows))},"
            f" median_error {_pct(median)}, median_l2_error {_pct(median_l2)}"
        )
    lines += [f"left_out {reason}: {report.left_out[reason]}" for reason in LEFT_OUT]
    return "\n".join(lines)


async def load(
    conn: AsyncConnection, since: datetime, until: datetime
) -> tuple[list[NetflowInterval], dict[int, list[RatePoint | RateGap]]]:
    """NetFlow intervals of the range and the polling series of their interfaces."""
    grouped: dict[tuple[int, int, datetime], NetflowInterval] = {}
    for r in await load_interface_rows(conn, since, until, source="netflow"):
        key = (r.device_id, r.if_index, r.interval_start)
        found = grouped.get(key)
        if found is None:
            found = grouped[key] = NetflowInterval(
                r.device_id, r.if_index, r.interface_id, r.interval_start, r.interval_seconds
            )
        found.inbound.add(r.basis, r.inbound)
        found.outbound.add(r.basis, r.outbound)
    series: dict[int, list[RatePoint | RateGap]] = {}
    margin = timedelta(hours=1)
    restarts: dict[int, list] = {}
    for i in grouped.values():
        if i.interface_id is None or i.interface_id in series:
            continue
        if i.device_id not in restarts:
            restarts[i.device_id] = await polling_store.device_restarts(conn, i.device_id)
        rows = await polling_store.interface_samples_of(
            conn, i.interface_id, since - margin, until + margin
        )
        series[i.interface_id] = rate_series(to_sample(row, restarts[i.device_id]) for row in rows)
    return list(grouped.values()), series

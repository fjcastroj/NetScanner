# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Coherence of the estimates with the counter samples (add-sflow-analysis D17).

Usage: ``python -m netscanner.sflow.coherence [--since ISO] [--until ISO]``,
read-only, run by the author in the ``sflow`` container of their own stack
after replaying a capture.

Per device, interface, direction and interval t: Ê is the estimated bytes of
t; Ĉ is the increase of the octet counter between the stored counter samples
of t−1 and t, scaled to the interval, ``Δcounter × T / (τ_t − τ_{t−1})``;
the relative error is ``e = (Ê − Ĉ) / Ĉ`` and the expected 95 % bound
``b = 1.96·√V / Ê``. A whole-range row per interface and direction compares
ΣÊ with the counter increase from the first to the last counter sample.

The output identifies devices, interfaces and intervals by sequence numbers
only, never by name, address, ``ifIndex``, time or byte count.

With ``--source netflow --counters snmp`` it compares NetFlow bytes with the
SNMP-polled counters instead (add-netflow-v5-input D12,
``netscanner.traffic.netflow_coherence``). Without options it behaves and
prints exactly as before.
"""

from __future__ import annotations

import argparse
import asyncio
import math
import statistics
import sys
from collections import Counter as Tally
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from netscanner.core.config import Settings, load_settings_or_exit
from netscanner.core.db import create_engine
from netscanner.traffic import netflow_coherence
from netscanner.traffic.estimates import Z95, Sum
from netscanner.traffic.reading import (
    CounterRow,
    InterfaceRow,
    Provisional,
    load_counter_rows,
    load_interface_rows,
)

DIRECTIONS = ("in", "out")
LEFT_OUT = ("missing_counter_sample", "counter_decrease", "zero_increase")
EXIT_NO_DATA = 2


@dataclass(frozen=True)
class Row:
    device: int  # sequence number
    interface: int  # sequence number within the device
    direction: str
    interval: int | None  # sequence number; None for the whole-range row
    samples: int
    error: float  # e
    bound: float | None  # b
    thin: bool
    samples_dropped: bool


@dataclass
class Report:
    rows: list[Row] = field(default_factory=list)
    totals: list[Row] = field(default_factory=list)
    left_out: Tally[str] = field(default_factory=Tally)


def _bound(estimate: int, variance: float) -> float | None:
    return Z95 * math.sqrt(variance) / estimate if estimate > 0 else None


def compare(estimates: list[InterfaceRow], counters: list[CounterRow], min_samples: int) -> Report:
    """Pure: the rows, whole-range rows and left-out counts of D17."""
    report = Report()
    device_numbers = {d: n for n, d in enumerate(sorted({r.device_id for r in estimates}), 1)}
    interval_numbers = {
        t: n for n, t in enumerate(sorted({r.interval_start for r in estimates}), 1)
    }
    by_interface: dict[tuple[int, int], dict[datetime, InterfaceRow]] = defaultdict(dict)
    for r in estimates:
        by_interface[(r.device_id, r.if_index)][r.interval_start] = r
    counter_at: dict[tuple[int, int], dict[datetime, CounterRow]] = defaultdict(dict)
    for c in counters:
        counter_at[(c.device_id, c.if_index)][c.interval_start] = c
    interface_numbers: dict[tuple[int, int], int] = {}
    for device in sorted(device_numbers):
        indexes = sorted(i for d, i in by_interface if d == device)
        interface_numbers.update({(device, i): n for n, i in enumerate(indexes, 1)})

    for key in sorted(by_interface):
        device, _ = key
        rows = by_interface[key]
        counts = counter_at.get(key, {})
        for direction in DIRECTIONS:
            total_e, total_v, total_samples, compared = 0, 0.0, 0, []
            decreased = False
            for start in sorted(rows):
                r = rows[start]
                est: Sum = r.inbound if direction == "in" else r.outbound
                previous = counts.get(start - timedelta(seconds=r.interval_seconds))
                current = counts.get(start)
                if previous is None or current is None:
                    report.left_out["missing_counter_sample"] += 1
                    continue
                before = (
                    previous.counter.in_octets if direction == "in" else previous.counter.out_octets
                )
                after = (
                    current.counter.in_octets if direction == "in" else current.counter.out_octets
                )
                seconds = (
                    current.counter.received_at - previous.counter.received_at
                ).total_seconds()
                if after < before:
                    report.left_out["counter_decrease"] += 1
                    decreased = True
                    continue
                if after == before or seconds <= 0:
                    report.left_out["zero_increase"] += 1
                    continue
                scaled = (after - before) * r.interval_seconds / seconds
                row = Row(
                    device_numbers[device],
                    interface_numbers[key],
                    direction,
                    interval_numbers[start],
                    est.samples,
                    (est.bytes - scaled) / scaled,
                    _bound(est.bytes, est.variance),
                    est.samples < min_samples,
                    est.drops > 0,
                )
                report.rows.append(row)
                compared.append(start)
                total_e += est.bytes
                total_v += est.variance
                total_samples += est.samples
            if not compared or decreased:
                continue
            first, last = (
                counts[compared[0] - timedelta(seconds=rows[compared[0]].interval_seconds)],
                counts[compared[-1]],
            )
            before = first.counter.in_octets if direction == "in" else first.counter.out_octets
            after = last.counter.in_octets if direction == "in" else last.counter.out_octets
            span = (last.counter.received_at - first.counter.received_at).total_seconds()
            covered = sum(rows[s].interval_seconds for s in compared)
            if after <= before or span <= 0:
                continue
            scaled = (after - before) * covered / span
            report.totals.append(
                Row(
                    device_numbers[device],
                    interface_numbers[key],
                    direction,
                    None,
                    total_samples,
                    (total_e - scaled) / scaled,
                    _bound(total_e, total_v),
                    total_samples < min_samples,
                    any(rows[s].inbound.drops for s in compared),
                )
            )
    return report


def _pct(value: float | None, signed: bool = True) -> str:
    if value is None:
        return "n/a"
    return f"{value * 100:+.1f}%" if signed else f"{value * 100:.1f}%"


def _label(row: Row) -> str:
    where = "all" if row.interval is None else f"interval {row.interval}"
    return f"device {row.device} interface {row.interface} {row.direction} {where}"


def _line(kind: str, row: Row) -> str:
    marks = (" thin" if row.thin else "") + (" samples_dropped" if row.samples_dropped else "")
    return (
        f"{kind} {_label(row)}: samples {row.samples} error {_pct(row.error)}"
        f" bound {_pct(row.bound, signed=False)}{marks}"
    )


def render(report: Report) -> str:
    lines = [_line("row", r) for r in report.rows]
    lines += [_line("total", r) for r in report.totals]
    for direction in DIRECTIONS:
        usable = [r for r in report.rows if r.direction == direction and not r.thin]
        within = [r for r in usable if r.bound is not None and abs(r.error) <= r.bound]
        median = statistics.median(r.error for r in usable) if usable else None
        median_abs = statistics.median(abs(r.error) for r in usable) if usable else None
        lines.append(
            f"summary {direction}: compared {len(usable)}, within_bound {len(within)},"
            f" median_error {_pct(median)}, median_abs_error {_pct(median_abs, signed=False)},"
            f" samples_dropped_rows {sum(r.samples_dropped for r in usable)}"
        )
    lines += [f"left_out {reason}: {report.left_out[reason]}" for reason in LEFT_OUT]
    return "\n".join(lines)


async def run(settings: Settings, since: datetime, until: datetime) -> Report:
    engine = create_engine(settings)
    try:
        async with engine.connect() as conn:
            estimates = await load_interface_rows(conn, since, until)
            counters = await load_counter_rows(conn, since, until)
    finally:
        await engine.dispose()
    return compare(estimates, counters, settings.sflow_min_samples)


async def run_netflow(
    settings: Settings, since: datetime, until: datetime
) -> netflow_coherence.Report:
    engine = create_engine(settings)
    try:
        async with engine.connect() as conn:
            intervals, series = await netflow_coherence.load(conn, since, until)
    finally:
        await engine.dispose()
    provisional = Provisional(datetime.now(UTC), settings.netflow_active_timeout)
    return netflow_coherence.compare(intervals, series, provisional)


PAIRS = {("sflow", "sflow"), ("netflow", "snmp")}


def _date(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise argparse.ArgumentTypeError("a time zone is required")
    return parsed.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Coherence of sFlow estimates with counters.")
    parser.add_argument("--since", type=_date, default=datetime(1970, 1, 1, tzinfo=UTC))
    parser.add_argument("--until", type=_date, default=datetime(9999, 1, 1, tzinfo=UTC))
    parser.add_argument("--source", choices=("sflow", "netflow"), default="sflow")
    parser.add_argument("--counters", choices=("sflow", "snmp"), default=None)
    args = parser.parse_args(argv)
    counters = args.counters or ("sflow" if args.source == "sflow" else "snmp")
    if (args.source, counters) not in PAIRS:
        print("supported: --source sflow --counters sflow, --source netflow --counters snmp",
              file=sys.stderr)  # fmt: skip
        return EXIT_NO_DATA
    settings = load_settings_or_exit()
    if args.source == "netflow":
        netflow = asyncio.run(run_netflow(settings, args.since, args.until))
        print(netflow_coherence.render(netflow))
        if not netflow.rows:
            print("no final interval with both NetFlow values and polled counters", file=sys.stderr)
            return EXIT_NO_DATA
        return 0
    report = asyncio.run(run(settings, args.since, args.until))
    print(render(report))
    if not report.rows:
        print("no interval with both estimates and counter samples", file=sys.stderr)
        return EXIT_NO_DATA
    return 0


if __name__ == "__main__":
    sys.exit(main())

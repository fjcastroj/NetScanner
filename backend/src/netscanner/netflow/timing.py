# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Flow time and its intervals (add-netflow-v5-input design D8). Pure code.

A NetFlow v5 record gives ``first`` and ``last`` in milliseconds of the
exporter's ``sys_uptime``. Their wall times are anchored on the receive time,
the timebase of sFlow and SNMP polling, never on the exporter's clock:

    t(x) = received_at − ((sys_uptime − x) mod 2³²) ms

The exporter's clock (``unix_secs``, ``unix_nsecs``) only gives its offset.

A flow inside one interval goes there whole. A flow crossing boundaries is
spread over the intervals in proportion to its time in each, in integer
milliseconds; every part but the last is rounded down and the last takes the
rest, so the parts add up exactly to the flow. A flow whose ``last`` is
before its ``first``, or more than 2 s after the export, goes whole to the
export interval and is flagged ``flow_time_invalid``. A flow longer than the
active timeout plus 60 s is flagged ``flow_span_exceeded``, and its parts
before that bound go to the earliest interval within it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final, Literal

UPTIME_MODULUS: Final = 2**32
FUTURE_TOLERANCE_MS: Final = 2000
SPAN_MARGIN_S: Final = 60

type Flag = Literal["flow_time_invalid", "flow_span_exceeded"]


@dataclass(frozen=True, slots=True)
class Part:
    interval_start: datetime
    octets: int
    packets: int


@dataclass(frozen=True, slots=True)
class Placement:
    parts: tuple[Part, ...]
    whole: bool  # the flow lies inside one interval: its counts need no assumption
    flag: Flag | None = None


def _signed(value: int) -> int:
    """A difference modulo 2³², as a signed number of milliseconds."""
    value %= UPTIME_MODULUS
    return value - UPTIME_MODULUS if value >= UPTIME_MODULUS // 2 else value


def _ms(when: datetime) -> int:
    return round(when.timestamp() * 1000)


def _at(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, tz=UTC)


def _split(total: int, overlaps: list[int], span: int) -> list[int]:
    parts = [total * o // span for o in overlaps[:-1]]
    return [*parts, total - sum(parts)]


def clock_offset_ms(unix_secs: int, unix_nsecs: int, received_at: datetime) -> int:
    """How far the exporter's clock is ahead of the receive time, in milliseconds."""
    return unix_secs * 1000 + unix_nsecs // 1_000_000 - _ms(received_at)


def place(
    *,
    first: int,
    last: int,
    sys_uptime: int,
    received_at: datetime,
    octets: int,
    packets: int,
    interval_seconds: int,
    active_timeout_seconds: int,
) -> Placement:
    """The traffic intervals of one record, and how much of it falls in each."""
    step = interval_seconds * 1000
    received = _ms(received_at)
    export_start = received - received % step
    age_first = _signed(sys_uptime - first)
    age_last = _signed(sys_uptime - last)
    if age_last < -FUTURE_TOLERANCE_MS or age_last > age_first:
        whole = Part(_at(export_start), octets, packets)
        return Placement((whole,), whole=False, flag="flow_time_invalid")
    # Within the tolerance a slightly future end is the export instant.
    end = received - max(age_last, 0)
    start = received - max(age_first, 0)
    flag: Flag | None = None
    bound = (active_timeout_seconds + SPAN_MARGIN_S) * 1000
    earliest = None
    if end - start > bound:
        flag = "flow_span_exceeded"
        earliest = (end - bound) - (end - bound) % step
    first_interval = start - start % step
    # A flow ending exactly on a boundary has nothing in the interval that starts there.
    closing = end - 1 if end > start else end
    last_interval = closing - closing % step
    if first_interval == last_interval:
        return Placement((Part(_at(first_interval), octets, packets),), whole=True, flag=flag)
    starts = list(range(first_interval, last_interval + 1, step))
    overlaps = [min(end, b + step) - max(start, b) for b in starts]
    span = end - start
    octet_parts = _split(octets, overlaps, span)
    packet_parts = _split(packets, overlaps, span)
    merged: dict[int, tuple[int, int]] = {}
    for b, o, p in zip(starts, octet_parts, packet_parts, strict=True):
        key = max(b, earliest) if earliest is not None else b
        before = merged.get(key, (0, 0))
        merged[key] = (before[0] + o, before[1] + p)
    parts = tuple(Part(_at(b), o, p) for b, (o, p) in sorted(merged.items()))
    return Placement(parts, whole=False, flag=flag)


def interval_of(when: datetime, interval_seconds: int) -> datetime:
    step = interval_seconds * 1000
    ms = _ms(when)
    return _at(ms - ms % step)


__all__ = ["Part", "Placement", "clock_offset_ms", "interval_of", "place"]

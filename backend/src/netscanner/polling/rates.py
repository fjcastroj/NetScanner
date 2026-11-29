# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Rates computed when reading, from pairs of samples (design D8, RF-07).

Pure code: no database, no SNMP. Rates are never stored; the reader passes
the samples of one interface and gets points and gaps.

Pairs are consecutive samples of the **same selection**; samples of
different selections never form a pair (D1). A ``not_available`` sample
breaks the series: the pair that ends in it is a gap with reason
``interface_not_available``, and the next usable sample starts a new
reference. A cycle that stored no sample (no response, error status, budget)
does not break it: the next pair simply spans the real interval. For each
pair the rules apply in this order, and the first one that holds decides:

0. ``Δt ≤ 0``: no rate, ``invalid_interval``.
1. Either ``sysUpTime`` missing: no rate, ``restart_unknown``.
2. New ``sysUpTime`` lower than the previous one, or lower than ``Δt − 5 s``:
   no rate, ``agent_restart``.
3. ``ifCounterDiscontinuityTime`` present in both and changed: no rate,
   ``counter_discontinuity``; missing in either: flag ``discontinuity_unknown``.
4. Counter width changed: no rate, ``counter_width_changed``.
5. Octets, 64-bit: a decrease is ``counter_reset``; otherwise observed
   (``counter-delta``), flagged ``above_speed`` and ``unreliable`` above the
   speed bound.
6. Octets, 32-bit: with ``d₀ = (B − A) mod 2^32`` and a valid bound, the
   increment is unique exactly when ``d₀ ≤ bound < d₀ + 2^32``; then it is
   observed (``counter-delta`` or ``counter32-single-wrap``). Otherwise it is
   the minimum increment, inferred (``counter32-minimum-increment``) and
   ``unreliable``, plus ``above_speed`` when ``d₀ > bound``.
7. Errors and discards: always inferred minimum increments (no bound applies),
   not ``unreliable``; a decrease is ``counter_decrease``.

"Observed" means the data determine the number of counter wraps; a rate
that depends on assuming it is inferred, with evidence. The arithmetic is
exact (fractions), so the edges of ``d₀ ≤ bound < d₀ + 2^32`` are decided
exactly; only the returned rates per second are floats.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from fractions import Fraction
from itertools import pairwise
from typing import Any

from netscanner.store.evidence import RecordInput, build_evidence
from netscanner.store.registry import Origin

WRAP32 = 2**32
MICROSECOND = timedelta(microseconds=1)
# ifType values for which IF-MIB's speed is a real limit (D8, hypothesis HP7):
# ethernetCsmacd(6) and ieee8023adLag(161).
BOUNDED_TYPES = frozenset({6, 161})
SPEED_MARGIN = Fraction(11, 10)  # 10 % for timing jitter
RESTART_TOLERANCE = 5  # seconds
USABLE_STATUSES = frozenset({"ok", "partial"})
SAMPLE_TABLE = "interface_samples"

METHOD_DELTA = "counter-delta"
METHOD_SINGLE_WRAP = "counter32-single-wrap"
METHOD_MINIMUM = "counter32-minimum-increment"

# Flags of the samples after an agent restart (D9), set by the reader.
MAPPING_FLAGS = frozenset({"mapping_not_verified", "mapping_changed"})


@dataclass(frozen=True)
class Sample:
    """What the rate rules need from one stored sample."""

    id: int
    query_id: int
    selection_id: int
    sampled_at: datetime
    counter_width: int
    status: str = "ok"
    sys_uptime: int | None = None  # hundredths of a second
    in_octets: int | None = None
    out_octets: int | None = None
    in_errors: int | None = None
    out_errors: int | None = None
    in_discards: int | None = None
    out_discards: int | None = None
    discontinuity_time: int | None = None
    speed_bps: int | None = None
    if_type: int | None = None
    # mapping_not_verified or mapping_changed after an agent restart (D9).
    mapping: str | None = None

    def __post_init__(self) -> None:
        if self.counter_width not in (32, 64):
            raise ValueError("counter_width must be 32 or 64")
        if self.mapping is not None and self.mapping not in MAPPING_FLAGS:
            raise ValueError("unknown mapping flag")


@dataclass(frozen=True)
class OctetRate:
    """One traffic direction over one interval."""

    bits_per_second: float | None
    increment: int | None = None  # octets
    origin: Origin | None = None
    method: str | None = None
    flags: frozenset[str] = frozenset()
    reason: str | None = None
    evidence: dict[str, Any] | None = None


@dataclass(frozen=True)
class EventCount:
    """Errors or discards over one interval: the increment and the rate per second."""

    increment: int | None
    per_second: float | None = None
    origin: Origin | None = None
    method: str | None = None
    flags: frozenset[str] = frozenset()
    reason: str | None = None
    evidence: dict[str, Any] | None = None


@dataclass(frozen=True)
class RatePoint:
    start: datetime
    end: datetime
    interval_s: float
    sample_ids: tuple[int, int]
    query_ids: tuple[int, int]
    in_octets: OctetRate
    out_octets: OctetRate
    in_errors: EventCount
    out_errors: EventCount
    in_discards: EventCount
    out_discards: EventCount
    flags: frozenset[str] = frozenset()


@dataclass(frozen=True)
class RateGap:
    """A pair with no rate, and why."""

    start: datetime
    end: datetime
    sample_ids: tuple[int, int]
    query_ids: tuple[int, int]
    reason: str
    flags: frozenset[str] = field(default_factory=frozenset)


# --- Pairs ------------------------------------------------------------------------------


def rate_series(samples: Iterable[Sample]) -> list[RatePoint | RateGap]:
    """Points and gaps of one interface, in time order.

    Consecutive samples of the same selection form a pair, never across two
    selections. A usable sample (``ok`` or ``partial``) after a usable one
    gives a point or a gap from the rules. A ``not_available`` sample after a
    usable one gives a gap with reason ``interface_not_available``; after it,
    no pair is formed until the next usable sample, which is a new reference.
    """
    ordered = sorted(samples, key=lambda s: (s.sampled_at, s.id))
    series: list[RatePoint | RateGap] = []
    for a, b in pairwise(ordered):
        if a.selection_id != b.selection_id or a.status not in USABLE_STATUSES:
            continue  # another period, or the reference was not available: start again
        if b.status in USABLE_STATUSES:
            series.append(rate_pair(a, b))
        else:
            series.append(
                RateGap(
                    a.sampled_at,
                    b.sampled_at,
                    (a.id, b.id),
                    (a.query_id, b.query_id),
                    "interface_not_available",
                )
            )
    return series


def rate_pair(a: Sample, b: Sample) -> RatePoint | RateGap:
    """The rates between two consecutive samples of one selection (rules 0 to 7)."""
    if a.selection_id != b.selection_id:
        raise ValueError("samples of different selections never form a pair")
    ids, queries = (a.id, b.id), (a.query_id, b.query_id)

    def gap(reason: str) -> RateGap:
        return RateGap(a.sampled_at, b.sampled_at, ids, queries, reason)

    dt = Fraction((b.sampled_at - a.sampled_at) // MICROSECOND, 10**6)
    if dt <= 0:
        return gap("invalid_interval")
    if a.sys_uptime is None or b.sys_uptime is None:
        return gap("restart_unknown")
    if is_agent_restart(a.sys_uptime, b.sys_uptime, dt):
        return gap("agent_restart")
    point_flags: set[str] = set()
    if a.discontinuity_time is None or b.discontinuity_time is None:
        point_flags.add("discontinuity_unknown")
    elif a.discontinuity_time != b.discontinuity_time:
        return gap("counter_discontinuity")
    if a.counter_width != b.counter_width:
        return gap("counter_width_changed")

    speed = _speed(a, b)
    if speed is not None and a.speed_bps != b.speed_bps:
        point_flags.add("speed_changed")
    bound = _bound(a, b, speed, dt)
    mapping = {flag for flag in (a.mapping, b.mapping) if flag is not None}
    point_flags |= mapping
    extra = {"unreliable"} if mapping else set()

    def octets(name: str) -> OctetRate:
        rate = _octets(a, b, getattr(a, name), getattr(b, name), dt, bound, speed)
        return _with_flags(rate, extra)

    def events(name: str) -> EventCount:
        return _with_flags(_events(a, b, getattr(a, name), getattr(b, name), dt), extra)

    return RatePoint(
        start=a.sampled_at,
        end=b.sampled_at,
        interval_s=float(dt),
        sample_ids=ids,
        query_ids=queries,
        in_octets=octets("in_octets"),
        out_octets=octets("out_octets"),
        in_errors=events("in_errors"),
        out_errors=events("out_errors"),
        in_discards=events("in_discards"),
        out_discards=events("out_discards"),
        flags=frozenset(point_flags),
    )


# --- Rules ------------------------------------------------------------------------------


def is_agent_restart(previous_uptime: int, uptime: int, dt: Fraction | float) -> bool:
    """Rule 2 (D8): the uptime went down, or is shorter than the interval minus 5 s.

    Uptimes in hundredths of a second, ``dt`` in seconds. Also used by the cycle
    to record a restart against the device's previous sample (D9).
    """
    dt = dt if isinstance(dt, Fraction) else Fraction(dt)
    return uptime < previous_uptime or Fraction(uptime, 100) < dt - RESTART_TOLERANCE


def _speed(a: Sample, b: Sample) -> int | None:
    """The larger speed of the pair, or None unless both samples have a speed."""
    if not a.speed_bps or not b.speed_bps:  # missing or zero: no known speed
        return None
    return max(a.speed_bps, b.speed_bps)


def _bound(a: Sample, b: Sample, speed: int | None, dt: Fraction) -> Fraction | None:
    """Most octets the interface can carry in ``dt``, or None when the speed is no limit."""
    if speed is None or a.if_type not in BOUNDED_TYPES or b.if_type not in BOUNDED_TYPES:
        return None
    return Fraction(speed) * dt / 8 * SPEED_MARGIN


def _octets(
    a: Sample,
    b: Sample,
    old: int | None,
    new: int | None,
    dt: Fraction,
    bound: Fraction | None,
    speed: int | None,
) -> OctetRate:
    if old is None or new is None:
        return OctetRate(None, reason="value_missing")

    def bps(increment: int) -> float:
        return float(Fraction(increment * 8) / dt)

    if b.counter_width == 64:
        d = new - old
        if d < 0:
            return OctetRate(None, reason="counter_reset")
        flags = (
            frozenset({"above_speed", "unreliable"})
            if bound is not None and d > bound
            else frozenset()
        )
        return OctetRate(bps(d), d, Origin.OBSERVED, METHOD_DELTA, flags)

    d0 = (new - old) % WRAP32
    if bound is not None and d0 <= bound < d0 + WRAP32:
        method = METHOD_DELTA if new >= old else METHOD_SINGLE_WRAP
        return OctetRate(bps(d0), d0, Origin.OBSERVED, method)
    flags = {"unreliable"}
    if bound is not None and d0 > bound:
        flags.add("above_speed")
    evidence = octet_evidence(a, b, old, new, dt, speed)
    return OctetRate(
        bps(d0), d0, Origin.INFERRED, METHOD_MINIMUM, frozenset(flags), evidence=evidence
    )


def _events(a: Sample, b: Sample, old: int | None, new: int | None, dt: Fraction) -> EventCount:
    if old is None or new is None:
        return EventCount(None, reason="value_missing")
    d = new - old
    if d < 0:
        return EventCount(None, reason="counter_decrease")
    return EventCount(
        d,
        float(Fraction(d) / dt),
        Origin.INFERRED,
        METHOD_MINIMUM,
        evidence=event_evidence(a, b, old, new, dt),
    )


def _with_flags[V: (OctetRate, EventCount)](value: V, extra: set[str]) -> V:
    if not extra or value.reason is not None:
        return value
    return type(value)(**{**value.__dict__, "flags": value.flags | frozenset(extra)})


# --- Evidence (task 2.2) -------------------------------------------------------------------


def _interval(dt: Fraction) -> float:
    return float(dt)


def octet_evidence(
    a: Sample, b: Sample, old: int, new: int, dt: Fraction, speed: int | None
) -> dict[str, Any]:
    """Speed, interface type, interval and both raw values of an inferred octet rate."""
    snapshot = {
        "speed_bps": speed,
        "if_type": b.if_type,
        "interval_s": _interval(dt),
        "previous": old,
        "current": new,
    }
    return _evidence(a, b, snapshot)


def event_evidence(a: Sample, b: Sample, old: int, new: int, dt: Fraction) -> dict[str, Any]:
    """Interval and both raw values of an error or discard increment (no speed applies)."""
    return _evidence(a, b, {"interval_s": _interval(dt), "previous": old, "current": new})


def _evidence(a: Sample, b: Sample, snapshot: dict[str, Any]) -> dict[str, Any]:
    """Validated by the store: format, registered method and the 16 KiB limit."""
    inputs = [
        RecordInput(table=SAMPLE_TABLE, id=a.id),
        RecordInput(table=SAMPLE_TABLE, id=b.id, snapshot=snapshot),
    ]
    return build_evidence(METHOD_MINIMUM, Origin.INFERRED, inputs).to_json()

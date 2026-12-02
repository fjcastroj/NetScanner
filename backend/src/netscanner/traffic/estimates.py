# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Traffic values and counter-sample rates as the API shows them. Pure code.

sFlow estimates (add-sflow-analysis D5, D7) are shown as before, with their
source. NetFlow values (add-netflow-v5-input D7) sum the parts of one source
over receptions and bases: a value is observed only when every part is
counted; otherwise it is inferred, and its parts, methods and observed share
are listed. Values of different sources are never added together.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from netscanner.store.models import (
    FLOW_VALUE_METHODS,
    NETFLOW_APPORTIONED_METHOD,
    NETFLOW_COUNTED_METHOD,
    NETFLOW_SAMPLED_METHOD,
    SFLOW_ESTIMATE_METHOD,
)

Z95 = 1.96


@dataclass
class Sum:
    """Estimated bytes and frames, samples, variance and rates of some samples."""

    bytes: int = 0
    frames: int = 0
    samples: int = 0
    variance: float = 0.0
    min_rate: int = 0
    max_rate: int = 0
    drops: int = 0
    flows: int = 0

    def add(self, other: Sum) -> None:
        self.bytes += other.bytes
        self.frames += other.frames
        self.samples += other.samples
        self.variance += other.variance
        self.drops += other.drops
        self.flows += other.flows
        if other.samples:
            self.min_rate = (
                other.min_rate if not self.min_rate else min(self.min_rate, other.min_rate)
            )
            self.max_rate = max(self.max_rate, other.max_rate)


def relative_error(bytes_: int, variance: float) -> float | None:
    """The 95 % relative error of an estimate, 1.96·√V / bytes (D5)."""
    if bytes_ <= 0:
        return None
    return Z95 * math.sqrt(variance) / bytes_


def estimate_view(s: Sum, seconds: float | None) -> dict[str, Any]:
    return {
        "bytes": s.bytes,
        "frames": s.frames,
        "bits_per_second": (s.bytes * 8 / seconds) if seconds else None,
        "samples": s.samples,
        "min_rate": s.min_rate or None,
        "max_rate": s.max_rate or None,
        "drops": s.drops,
        "relative_error_95": relative_error(s.bytes, s.variance),
        "flags": ["samples_dropped"] if s.drops else [],
        "origin": "inferred",
        "method": SFLOW_ESTIMATE_METHOD,
        "source": "sflow",
        "basis": "sampled",
    }


@dataclass
class Value:
    """The NetFlow parts of one interface direction, key or interval, per basis."""

    parts: dict[str, Sum] = field(default_factory=dict)
    flows_lost: bool = False
    apportioned: bool = False  # sampled parts of flows spread over intervals

    def add(
        self, basis: str, s: Sum, *, flows_lost: bool = False, apportioned: bool = False
    ) -> None:
        self.parts.setdefault(basis, Sum()).add(s)
        self.flows_lost = self.flows_lost or flows_lost
        self.apportioned = self.apportioned or apportioned

    def merge(self, other: Value) -> None:
        for basis, s in other.parts.items():
            self.add(basis, s)
        self.flows_lost = self.flows_lost or other.flows_lost
        self.apportioned = self.apportioned or other.apportioned

    def total(self) -> Sum:
        out = Sum()
        for s in self.parts.values():
            out.add(s)
        return out

    def used(self) -> bool:
        return any(s.bytes or s.flows or s.samples for s in self.parts.values())


def _netflow_method(bases: set[str]) -> str:
    """The method that makes the value what it is: the counted one only when every part
    is counted; otherwise the assumption that makes it inferred."""
    if bases == {"counted"}:
        return NETFLOW_COUNTED_METHOD
    if "sampled" in bases:
        return NETFLOW_SAMPLED_METHOD
    return NETFLOW_APPORTIONED_METHOD


def netflow_view(
    v: Value, seconds: float | None, *, provisional: bool | None = None
) -> dict[str, Any]:
    total = v.total()
    bases = {b for b, s in v.parts.items() if s.bytes or s.flows or s.samples}
    counted = v.parts.get("counted", Sum()).bytes
    flags = []
    if v.flows_lost:
        flags.append("flows_lost")
    if v.apportioned or "apportioned" in bases:
        flags.append("apportioned")
    return {
        "bytes": total.bytes,
        "frames": total.frames,
        "bits_per_second": (total.bytes * 8 / seconds) if seconds else None,
        "samples": total.samples,
        "flows": total.flows,
        "min_rate": total.min_rate or None,
        "max_rate": total.max_rate or None,
        "drops": 0,
        "relative_error_95": relative_error(total.bytes, total.variance) if total.samples else None,
        "flags": flags,
        "origin": "observed" if bases == {"counted"} else "inferred",
        "method": _netflow_method(bases) if bases else NETFLOW_COUNTED_METHOD,
        "source": "netflow",
        "observed_share": (counted / total.bytes) if total.bytes else None,
        "parts": [
            {
                "basis": basis,
                "bytes": v.parts[basis].bytes,
                "frames": v.parts[basis].frames,
                "samples": v.parts[basis].samples,
                "flows": v.parts[basis].flows,
                "origin": FLOW_VALUE_METHODS[("netflow/5", basis)][0],
                "method": FLOW_VALUE_METHODS[("netflow/5", basis)][1],
            }
            for basis in ("counted", "apportioned", "sampled")
            if basis in bases
        ],
        "provisional": provisional,
    }


@dataclass(frozen=True)
class Counter:
    """A stored counter sample: what a rate needs."""

    received_at: datetime
    in_octets: int
    out_octets: int


def counter_rates(previous: Counter, current: Counter) -> dict[str, dict[str, Any]]:
    """Observed rates of two consecutive counter samples of one interface (D7).

    A decrease is a reset, a reboot or a wrap that cannot be told apart: no
    rate, the gap ``counter_decrease``. A non-positive interval gives
    ``invalid_interval``.
    """
    seconds = (current.received_at - previous.received_at).total_seconds()
    out: dict[str, dict[str, Any]] = {}
    for direction, before, after in (
        ("in", previous.in_octets, current.in_octets),
        ("out", previous.out_octets, current.out_octets),
    ):
        if seconds <= 0:
            out[direction] = {"bits_per_second": None, "reason": "invalid_interval"}
        elif after < before:
            out[direction] = {"bits_per_second": None, "reason": "counter_decrease"}
        else:
            out[direction] = {
                "bits_per_second": (after - before) * 8 / seconds,
                "increment": after - before,
                "seconds": seconds,
                "origin": "observed",
                "method": "counter-delta",
            }
    return out

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Estimates and counter-sample rates as the API shows them (D5, D7). Pure code."""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from netscanner.store.models import SFLOW_ESTIMATE_METHOD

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

    def add(self, other: Sum) -> None:
        self.bytes += other.bytes
        self.frames += other.frames
        self.samples += other.samples
        self.variance += other.variance
        self.drops += other.drops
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

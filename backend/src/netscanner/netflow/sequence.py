# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Lost flows from ``flow_sequence`` (add-netflow-v5-input design D10). Pure code.

``flow_sequence`` is the sequence number of the first flow in a datagram,
counting flows. Per exporter device, listen port, engine type and engine id,
the next datagram is expected at the last sequence plus its count, modulo 2³².
With d the difference between what arrived and what was expected:

- 0 < d ≤ 1 000 000: d flows were lost;
- −10 000 ≤ d < 0: a datagram arrived late (``out_of_order``): it is used, and
  the flows it brings are taken back from the losses counted for its gap;
- a larger jump, or a ``sys_uptime`` more than 60 s lower than the previous
  datagram's (a late datagram is only a little older; a wrap is not a
  decrease): the exporter restarted, and nothing is counted as lost.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

MODULUS: Final = 2**32
MAX_LOSS: Final = 1_000_000
MAX_LATE: Final = 10_000
MAX_LATE_UPTIME_MS: Final = 60_000
MAX_KEYS: Final = 10_000  # exporters and engines tracked at once, bounded anyway

type Key = tuple[int, int, int, int]  # device, listen port, engine type, engine id


@dataclass(frozen=True, slots=True)
class Outcome:
    lost: int = 0  # negative: flows of a late datagram taken back
    out_of_order: bool = False
    restart: bool = False


def _signed(value: int) -> int:
    value %= MODULUS
    return value - MODULUS if value >= MODULUS // 2 else value


class SequenceTracker:
    def __init__(self) -> None:
        self.expected: dict[Key, tuple[int, int]] = {}  # next sequence, last uptime

    def observe(self, key: Key, sequence: int, count: int, sys_uptime: int) -> Outcome:
        known = self.expected.get(key)
        following = (sequence + count) % MODULUS
        if known is None:
            if len(self.expected) >= MAX_KEYS:
                self.expected.clear()
            self.expected[key] = (following, sys_uptime)
            return Outcome()
        expected, last_uptime = known
        went_back = _signed(last_uptime - sys_uptime) > MAX_LATE_UPTIME_MS
        d = _signed(sequence - expected)
        if went_back or d > MAX_LOSS or d < -MAX_LATE:
            self.expected[key] = (following, sys_uptime)
            return Outcome(restart=True)
        if d < 0:
            return Outcome(lost=-count, out_of_order=True)
        self.expected[key] = (following, sys_uptime)
        return Outcome(lost=d)

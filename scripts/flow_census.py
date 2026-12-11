# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Census of flow datagrams in classic pcap files (add-sflow-analysis D15).

Prints counts only: packets, UDP datagrams, datagrams per flow protocol and
version, for sFlow v5 the samples per type and the malformed datagrams, and
for NetFlow v5 (add-netflow-v5-input D14) the records, malformed datagrams,
invalid records, lost flows, out-of-order datagrams and exporter restarts,
and the datagrams per sampling mode and interval (at most 8 pairs, the rest
added up): the exporter's settings that hypothesis NF1 needs. Lost flows
follow the receiver's rule per engine type and id; a capture should hold one
exporter, as the replay procedure says.

It never prints, stores or sends an address, port, agent, exporter, engine,
interface number, sampling value of a subsequence, file name or path,
timestamp, payload byte or digest, and opens no socket. Standard
library only; it imports nothing from NetScanner, so ``classify`` is a copy
of ``netscanner.sflow.classify.classify`` (a test checks that they agree).

After these lines, the NetFlow v5 sequence diagnostic (add-netflow-sequence-census):
per file and per sequence flow, the explanation models, a conclusion and its
evidence, with experimental criteria; compact, or complete with ``--detail``.
Its values are numbers, codes or ``name=number`` fields; files are named by
position, flows and subsequences by order of appearance.

To share the NF3 results, share only the ``netflow/5 sequence`` section; the
lines before it stay as they are and are not shared. ``evidence: conclusive``
means that one explanation meets the experimental criteria printed at the start
of the section, not that it demonstrates how the exporter works inside.
``loss_cause: none`` means that the selected model finds no gaps, not that no
loss is guaranteed.

Usage: python scripts/flow_census.py [--detail] FILE [FILE...]
On Windows with application control, run it in an ephemeral container with no
network, as uid 1001, the scripts and captures folders mounted read-only, and
the output written outside the repository (README, NetFlow v5 sequence
diagnostic):
  docker run --rm --network none --user 1001 -e PYTHONDONTWRITEBYTECODE=1
    -v SCRIPTS:/scripts:ro -v CAPTURES:/captures:ro python:3.12-slim
    python /scripts/flow_census.py [--detail] /captures/FILE
    | Out-File -Encoding utf8 OUTPUT
Exit codes: 0 counted (also with truncated or malformed data); 2 usage error,
or unsupported or unreadable file; 3 internal error. Error messages are fixed
text and name a file only by its position.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from collections import Counter, deque
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

import flow_pcap

LABELS = ("sflow/5", "sflow/4", "sflow/2", "netflow/5", "netflow/9", "ipfix/10", "unknown")
SAMPLE_NAMES = {
    1: "flow_samples",
    2: "counter_samples",
    3: "expanded_flow_samples",
    4: "expanded_counter_samples",
}
SFLOW_FIELDS = (
    "flow_samples",
    "expanded_flow_samples",
    "counter_samples",
    "expanded_counter_samples",
    "other_samples",
    "malformed_datagrams",
)
RECORD_FIELDS = ("packets", "udp_datagrams", "non_udp_packets", "ip_fragments", "truncated_records")
NETFLOW_FIELDS = (
    "records",
    "malformed_datagrams",
    "invalid_records",
    "lost_flows",
    "out_of_order",
    "exporter_restarts",
)
MAX_SAMPLING_PAIRS = 8


# --- Copy of netscanner.sflow.classify.classify (design D14) ---------------


def classify(data: bytes) -> str:
    """One of ``LABELS``. Reads at most the first 24 bytes; never raises."""
    size = len(data)
    if size >= 8:
        version, address_type = struct.unpack_from("!II", data)
        if version in (2, 4, 5) and address_type in (1, 2):
            return f"sflow/{version}"
    if size < 4:
        return "unknown"
    first, second = struct.unpack_from("!HH", data)
    if first == 5 and size >= 24:  # the decoder checks count and length (add-netflow-v5-input D3)
        return "netflow/5"
    if first == 9 and size >= 24:
        (flowset,) = struct.unpack_from("!H", data, 20)
        if flowset in (0, 1) or flowset >= 256:
            return "netflow/9"
    if first == 10 and second == size and size >= 20:
        (set_id,) = struct.unpack_from("!H", data, 16)
        if set_id in (2, 3) or set_id >= 256:
            return "ipfix/10"
    return "unknown"


# --- sFlow v5 sample walk ----------------------------------------------------


def sflow_samples(data: bytes) -> Counter[str] | None:
    """Samples per type of an sFlow v5 datagram, or None if it is malformed."""
    try:
        (address_type,) = struct.unpack_from("!I", data, 4)
        pos = 8 + (4 if address_type == 1 else 16) + 12
        (count,) = struct.unpack_from("!I", data, pos)
        pos += 4
        if count * 8 > len(data) - pos:
            return None
        found: Counter[str] = Counter()
        for _ in range(count):
            fmt, length = struct.unpack_from("!II", data, pos)
            pos += 8
            if length > len(data) - pos:
                return None
            pos += length
            found[SAMPLE_NAMES.get(fmt, "other_samples")] += 1
        if pos != len(data):
            return None
        return found
    except struct.error:
        return None


# --- NetFlow v5 (add-netflow-v5-input D3, D10, D14) ---------------------------

NETFLOW_HEADER = struct.Struct("!HHIIIIBBH")
MODULUS = 2**32


def _signed(value: int) -> int:
    value %= MODULUS
    return value - MODULUS if value >= MODULUS // 2 else value


class NetflowCensus:
    """The receiver's checks on NetFlow v5 datagrams, as counts."""

    def __init__(self) -> None:
        self.counts: Counter[str] = Counter()
        self.sampling: Counter[tuple[int, int]] = Counter()
        self.expected: dict[tuple[int, int], tuple[int, int]] = {}

    def add(self, data: bytes) -> None:
        if len(data) < 24:
            self.counts["malformed_datagrams"] += 1
            return
        (_, count, uptime, _, _, sequence, engine_type, engine_id, sampling) = (
            NETFLOW_HEADER.unpack_from(data)
        )
        if not 1 <= count <= 30 or len(data) != 24 + 48 * count:
            self.counts["malformed_datagrams"] += 1
            return
        self.sampling[(sampling >> 14, sampling & 0x3FFF)] += 1
        for n in range(count):
            packets, octets = struct.unpack_from("!II", data, 24 + 48 * n + 16)
            if packets == 0 or octets < 20 * packets:
                self.counts["invalid_records"] += 1
            else:
                self.counts["records"] += 1
        self._sequence((engine_type, engine_id), sequence, count, uptime)

    def _sequence(self, key: tuple[int, int], sequence: int, count: int, uptime: int) -> None:
        following = (sequence + count) % MODULUS
        known = self.expected.get(key)
        if known is None:
            self.expected[key] = (following, uptime)
            return
        expected, last_uptime = known
        d = _signed(sequence - expected)
        if _signed(last_uptime - uptime) > 60_000 or d > 1_000_000 or d < -10_000:
            self.counts["exporter_restarts"] += 1
            self.expected[key] = (following, uptime)
        elif d < 0:
            self.counts["out_of_order"] += 1
            self.counts["lost_flows"] -= count  # the flows of its gap arrived after all
        else:
            self.counts["lost_flows"] += d
            self.expected[key] = (following, uptime)

    def lines(self) -> list[str]:
        out = [f"netflow/5 {name}: {max(self.counts[name], 0)}" for name in NETFLOW_FIELDS]
        ranked = sorted(self.sampling.items(), key=lambda kv: (-kv[1], kv[0]))
        for (mode, interval), n in sorted(ranked[:MAX_SAMPLING_PAIRS]):
            out.append(f"netflow/5 sampling mode {mode} interval {interval}: {n}")
        out.append(f"netflow/5 sampling other: {sum(n for _, n in ranked[MAX_SAMPLING_PAIRS:])}")
        return out


# --- NetFlow v5 sequence diagnostic (add-netflow-sequence-census) ------------------
#
# Per file, well-formed NetFlow v5 datagrams are grouped into sequence flows by
# (source address, destination port, engine type, engine id), numbered by first
# appearance (D3). Raw addresses and ports become per-file ordinals at once and
# are never printed; payload digests stay in memory. Two layers per flow:
# - on arrival: datagrams, records, duplicates and reused sequences, the
#   receiver's current rule, the gap distribution, sys_uptime and flow_sequence
#   steps (D4);
# - after the joint-backward-jump resolution (D7), which may wait for up to 3
#   following datagrams: late datagrams, restarts and ambiguous jumps.

MAX_LOSS = 1_000_000  # the receiver's thresholds (add-netflow-v5-input D10)
MAX_LATE = 10_000
MAX_LATE_UPTIME_MS = 60_000
MAX_RECORDS = 30  # records per NetFlow v5 datagram
UPTIME_WRAP_MS = 3_600_000  # a raw decrease with a forward step up to 1 h is a wrap
MAX_TRACKED_FLOWS = 1024  # per file (D3)
DIGEST_WINDOW = 1024  # per flow (D4)
LOOKAHEAD = 3  # following datagrams that resolve a joint backward jump (D7)

GAP_RANGES = (
    "zero",
    "ahead_1_30",
    "ahead_31_1000",
    "ahead_1001_1000000",
    "ahead_over_1000000",
    "behind_1_30",
    "behind_31_10000",
    "behind_over_10000",
)
ANOMALIES = (
    "duplicates",
    "cross_port_identical",
    "sequence_reused",
    "late",
    "uptime_back",
    "uptime_back_over_60s",
    "restarts",
    "restarts_ambiguous",
    "sequence_wrap",
    "uptime_wrap",
)


def gap_range(d: int) -> str:
    """The fixed range of a difference between received and expected sequence."""
    if d == 0:
        return "zero"
    if d > 0:
        if d <= MAX_RECORDS:
            return "ahead_1_30"
        if d <= 1000:
            return "ahead_31_1000"
        return "ahead_1001_1000000" if d <= MAX_LOSS else "ahead_over_1000000"
    if d >= -MAX_RECORDS:
        return "behind_1_30"
    return "behind_31_10000" if d >= -MAX_LATE else "behind_over_10000"


@dataclass(frozen=True, slots=True)
class Datagram:
    """What the diagnostic keeps of one well-formed datagram, in memory only."""

    sequence: int
    count: int
    uptime: int
    source_port: int  # per-file ordinal, never the port
    mode: int
    interval: int
    digest: bytes  # 8-byte BLAKE2b of the payload, never printed
    identical: bool = False  # cross_port_identical: its units were already received (D5)


class CurrentRule:
    """A copy of the receiver's rule (netscanner.netflow.sequence), for one flow."""

    def __init__(self) -> None:
        self.known: tuple[int, int] | None = None  # next sequence, last uptime
        self.lost = 0  # signed: late datagrams take their flows back
        self.out_of_order = 0
        self.restarts = 0

    @property
    def printed_lost(self) -> int:
        """The net loss as printed: at least 0, as the existing ``lost_flows`` line."""
        return max(self.lost, 0)

    def observe(self, sequence: int, count: int, uptime: int) -> int | None:
        """Feed one datagram; returns d before the restart decision, None for the first."""
        following = (sequence + count) % MODULUS
        if self.known is None:
            self.known = (following, uptime)
            return None
        expected, last_uptime = self.known
        d = _signed(sequence - expected)
        if _signed(last_uptime - uptime) > MAX_LATE_UPTIME_MS or d > MAX_LOSS or d < -MAX_LATE:
            self.restarts += 1
            self.known = (following, uptime)
        elif d < 0:
            self.out_of_order += 1
            self.lost -= count
        else:
            self.lost += d
            self.known = (following, uptime)
        return d


def uptime_step(previous: int, uptime: int) -> tuple[bool, int]:
    """(wrapped, how far back) from one sys_uptime to the next; back 0 if not back."""
    if uptime < previous:
        if (uptime - previous) % MODULUS <= UPTIME_WRAP_MS:
            return True, 0
        return False, previous - uptime
    if uptime - previous > MODULUS // 2:  # back across the wrap point
        return False, (previous - uptime) % MODULUS
    return False, 0


# --- Explanation models (D5, D6) ------------------------------------------------------
#
# A model is an advance unit (per record: step = count; per datagram: step = 1)
# with a separation of the flow into subsequences. Each subsequence classifies
# every datagram once, in capture order, in positions relative to its first
# datagram (so wraps need no special case), records the gaps ahead as ranges and
# fills them with late datagrams. Joint backward jumps are resolved within the
# subsequence with the same rule as the flow (D7).

UNITS = ("per_record", "per_datagram")
SEPARATIONS = ("none", "by_source_port", "by_sampling_mode", "by_sampling_interval", "chains")
TRANSITIONS = (
    "first",
    "in_sequence",
    "ahead",
    "late",
    "overlap",
    "uncertain",
    "uncertain_start",
    "restart",
    "reset",
    "ambiguous",
)
UNEXPLAINED = ("overlap", "uncertain", "ambiguous")  # at most 1 % of transitions
NEUTRAL = ("uncertain_start",)  # neither for nor against the fit (D5)
MAX_GAP_RANGES = 64  # per subsequence (D5)
MAX_SUBSEQUENCES = 64  # per model; beyond, datagrams are not modelled and it does not fit
MAX_CHAINS = 8  # D6
# Experimental criteria (D5, D8), printed as such; to be revised only after real runs.
MIN_COVERAGE_BP = 9500
MAX_UNEXPLAINED_PERCENT = 1
MIN_SUBSEQUENCE_DATAGRAMS = 3
MIN_ALTERNATIONS = 2  # switches in each direction for two subsequences to interleave
MIN_FLOW_DATAGRAMS = 20  # D8
MAX_DETAILED_FLOWS = 32  # D10
CRITERIA = (  # printed at the start of the section, as experimental (D9)
    ("min_coverage_bp", MIN_COVERAGE_BP),
    ("max_unexplained_percent", MAX_UNEXPLAINED_PERCENT),
    ("min_subsequence_datagrams", MIN_SUBSEQUENCE_DATAGRAMS),
    ("min_alternations", MIN_ALTERNATIONS),
    ("min_flow_datagrams", MIN_FLOW_DATAGRAMS),
    ("max_gap_ranges", MAX_GAP_RANGES),
    ("max_detailed_flows", MAX_DETAILED_FLOWS),
)
SEGMENT = 2**40  # distance between segments after a reset or restart, in positions


class Subsequence:
    """One subsequence of one model: counts and bounded state (D5, D7)."""

    def __init__(self, per_datagram: bool) -> None:
        self.per_datagram = per_datagram
        self.datagrams = 0
        self.records = 0
        self.received = 0
        self.transitions: Counter[str] = Counter()
        self.moves = 0  # transitions that count for the 1 % criterion
        self.gaps: list[tuple[int, int]] = []  # sorted, disjoint [start, end) positions
        self.gaps_forgotten = 0
        self.forgotten_lost = 0
        self.forgotten: tuple[int, int] | None = None  # the forgotten span
        self._expected: tuple[int, int] | None = None  # next sequence (mod 2**32), position
        self._last: Datagram | None = None
        self._top = 0  # highest position reached, for the next segment
        self._origin = 0  # position of the first datagram of the current segment
        self._pending: list[Datagram] = []
        self.last_arrival = 0  # in the model's capture order

    @property
    def lost(self) -> int:
        """Units still lost: in recorded gaps, and in forgotten ones."""
        return sum(end - start for start, end in self.gaps) + self.forgotten_lost

    def step(self, dg: Datagram) -> int:
        return 1 if self.per_datagram else dg.count

    def expected_sequence(self) -> int | None:
        return None if self._expected is None else self._expected[0]

    def add(self, dg: Datagram) -> None:
        self.datagrams += 1
        self.records += dg.count
        if self._pending:
            self._pending.append(dg)
            if len(self._pending) > LOOKAHEAD:
                self._resolve()
        elif self._candidate(dg):
            self._pending.append(dg)
        else:
            self._classify(dg)

    def finish(self) -> None:
        while self._pending:
            self._resolve()
        self._last = None
        self._expected = None

    def _candidate(self, dg: Datagram) -> bool:
        last = self._last
        if last is None:
            return False
        d = _signed(dg.sequence - (last.sequence + self.step(last)))
        wrapped, back = uptime_step(last.uptime, dg.uptime)
        return d < -MAX_LATE and not wrapped and back > MAX_LATE_UPTIME_MS

    def _resolve(self) -> None:
        candidate, following = self._pending[0], self._pending[1:]
        self._pending = []
        outcome = resolve_jump(candidate, self._last, following, per_datagram=self.per_datagram)
        if outcome == "restart":
            self._new_segment(candidate, "restart")
        elif outcome == "late":
            assert self._expected is not None  # noqa: S101 - a candidate has a predecessor
            position = self._expected[1] + _signed(candidate.sequence - self._expected[0])
            self._behind(candidate, position)
        else:
            self._count("ambiguous", candidate)
        for dg in following:  # they may hold another candidate
            if self._pending:
                self._pending.append(dg)
            elif self._candidate(dg):
                self._pending.append(dg)
            else:
                self._classify(dg)

    def _classify(self, dg: Datagram) -> None:
        if self._expected is None:
            self._count("first", dg)
            self._advance(dg, 0)
            return
        expected, position = self._expected
        d = _signed(dg.sequence - expected)
        if d == 0:
            self._count("in_sequence", dg)
            self._advance(dg, position)
        elif 0 < d <= MAX_LOSS:
            self._count("ahead", dg)
            self._record_gap(position, position + d)
            self._advance(dg, position + d)
        elif -MAX_LATE <= d < 0:
            self._behind(dg, position + d)
        else:
            self._new_segment(dg, "reset")

    def _count(self, kind: str, dg: Datagram) -> None:
        """One transition. Moves, the base of the 1 % criterion, leave out first and
        neutral transitions and every transition of an identical datagram from
        another source port, so that the base is the same set in every model (D5)."""
        self.transitions[kind] += 1
        if kind != "first" and kind not in NEUTRAL and not dg.identical:
            self.moves += 1

    def _advance(self, dg: Datagram, position: int) -> None:
        step = self.step(dg)
        if not dg.identical:
            self.received += step
        self._expected = ((dg.sequence + step) % MODULUS, position + step)
        self._top = max(self._top, position + step)
        self._last = dg

    def _new_segment(self, dg: Datagram, kind: str) -> None:
        """A reset or a restart: the gaps so far stay lost; positions move on."""
        self._count(kind, dg)
        self._origin = self._top + SEGMENT
        self._advance(dg, self._origin)

    def _behind(self, dg: Datagram, start: int) -> None:
        end = start + self.step(dg)
        for i, (low, high) in enumerate(self.gaps):
            if low <= start and end <= high:
                self._count("late", dg)
                if not dg.identical:
                    self.received += end - start
                self.gaps[i : i + 1] = [r for r in ((low, start), (end, high)) if r[0] < r[1]]
                return
        span = self.forgotten
        if span is not None and start < span[1] and end > span[0]:
            self._count("uncertain", dg)
        elif start < self._origin:  # before the first sequence seen: nothing to compare
            self._count("uncertain_start", dg)
        else:
            self._count("overlap", dg)

    def _record_gap(self, start: int, end: int) -> None:
        self.gaps.append((start, end))  # ahead of every recorded gap: stays sorted
        if len(self.gaps) > MAX_GAP_RANGES:
            low, high = self.gaps.pop(0)  # the oldest, also the lowest
            self.gaps_forgotten += 1
            self.forgotten_lost += high - low
            span = self.forgotten
            self.forgotten = (
                (low, high) if span is None else (min(span[0], low), max(span[1], high))
            )


@dataclass
class Model:
    """One explanation of a flow: a unit and a separation (D5)."""

    unit: str
    separation: str
    subsequences: dict[object, Subsequence] = field(default_factory=dict)
    order: list[Subsequence] = field(default_factory=list)  # by first appearance
    unmodelled: int = 0  # datagrams beyond MAX_SUBSEQUENCES
    cross_port_identical: int = 0  # received by every model; classified only by port
    interleaved: bool = False  # D5
    partition_group: int = 0  # index of the first model of the same unit and partition
    arrivals: int = 0
    # Internal only, never printed, discarded when the file ends (D8): a digest of
    # which subsequence each datagram went to, and the switches between subsequences.
    _partition: Any = field(default_factory=lambda: hashlib.blake2b(digest_size=16))
    _switches: dict[tuple[int, int], int] = field(default_factory=dict)
    _previous: int | None = None

    @property
    def per_datagram(self) -> bool:
        return self.unit == "per_datagram"

    def add(self, dg: Datagram) -> None:
        if dg.identical:
            self.cross_port_identical += 1
            if self.separation != "by_source_port":
                return  # a neutral duplicate here: its original was already modelled
        self.arrivals += 1
        key = self._key(dg)
        sub = self.subsequences.get(key)
        if sub is None:
            if len(self.order) >= MAX_SUBSEQUENCES:
                self.unmodelled += 1
                self._partition.update(b"\xff")
                return
            sub = Subsequence(self.per_datagram)
            self.subsequences[key] = sub
            self.order.append(sub)
        index = self.order.index(sub)
        self._alternate(index, sub)
        sub.last_arrival = self.arrivals
        self._partition.update(index.to_bytes(1, "big"))
        sub.add(dg)

    def _alternate(self, index: int, sub: Subsequence) -> None:
        """D5: two subsequences interleave when, taking only their datagrams in
        capture order, the arrivals switch from one to the other at least
        MIN_ALTERNATIONS times in each direction. One late datagram inside another
        subsequence is one switch each way, not interleaving."""
        previous, self._previous = self._previous, index
        if self.interleaved or previous is None or previous == index:
            return
        since = sub.last_arrival  # 0 for a new subsequence
        for other_index, other in enumerate(self.order):
            if other_index == index or other.last_arrival <= since:
                continue  # no datagram of the other one since this one's last
            pair = (other_index, index)
            self._switches[pair] = self._switches.get(pair, 0) + 1
            back = self._switches.get((index, other_index), 0)
            if self._switches[pair] >= MIN_ALTERNATIONS and back >= MIN_ALTERNATIONS:
                self.interleaved = True
                return

    def _key(self, dg: Datagram) -> object:
        if self.separation == "none":
            return 0
        if self.separation == "by_source_port":
            return dg.source_port
        if self.separation == "by_sampling_mode":
            return dg.mode
        if self.separation == "by_sampling_interval":
            return dg.interval
        return self._chain(dg)

    def _chain(self, dg: Datagram) -> object:
        """D6: equal expected sequence, else the smallest gap ahead within one
        datagram, else a new chain (up to 8), else the nearest expected sequence."""
        tolerance = 1 if self.per_datagram else MAX_RECORDS
        best: tuple[int, int] | None = None
        nearest: tuple[int, int] | None = None
        for index, sub in enumerate(self.order):
            expected = sub.expected_sequence()
            if expected is None:
                continue
            d = _signed(dg.sequence - expected)
            if d == 0:
                return index
            if 0 < d <= tolerance and (best is None or d < best[0]):
                best = (d, index)
            if nearest is None or abs(d) < nearest[0]:
                nearest = (abs(d), index)
        if best is not None:
            return best[1]
        if len(self.order) < MAX_CHAINS or nearest is None:
            return len(self.order)
        return nearest[1]

    def finish(self) -> None:
        for sub in self.order:
            sub.finish()
        self.subsequences.clear()  # keys are ports and sampling values: dropped
        self._switches.clear()
        self._previous = None

    def partition_digest(self) -> bytes:
        """Internal: compared between models at the end of the file, never printed."""
        return self._partition.digest()

    def discard_partition(self) -> None:
        self._partition = None

    # -- results -------------------------------------------------------------------

    def total(self, name: str) -> int:
        return sum(getattr(sub, name) for sub in self.order)

    def transitions(self, name: str) -> int:
        return sum(sub.transitions[name] for sub in self.order)

    @property
    def lost(self) -> int:
        return self.total("lost")

    @property
    def coverage_bp(self) -> int:
        received, lost = self.total("received"), self.lost
        return 10_000 if received + lost == 0 else 10_000 * received // (received + lost)

    @property
    def fragments(self) -> int:
        """Subsequences with fewer than the minimum of datagrams (chains: D6)."""
        return sum(1 for sub in self.order if sub.datagrams < MIN_SUBSEQUENCE_DATAGRAMS)

    @property
    def uncertain_or_forgotten(self) -> bool:
        return self.transitions("uncertain") > 0 or self.total("gaps_forgotten") > 0

    @property
    def fits(self) -> bool:
        """D5: coverage, no reset, few unexplained transitions, no short subsequence,
        every datagram modelled. Neutral transitions count neither way."""
        moves = self.total("moves")
        unexplained = sum(self.transitions(name) for name in UNEXPLAINED)
        return (
            bool(self.order)
            and self.coverage_bp >= MIN_COVERAGE_BP
            and self.transitions("reset") == 0
            and unexplained * 100 <= MAX_UNEXPLAINED_PERCENT * moves
            and self.fragments == 0
            and self.unmodelled == 0
        )

    @property
    def unexplained_bp(self) -> int:
        """Shown only: overlap, uncertain and ambiguous transitions per 10 000 moves.
        The fit itself compares them with MAX_UNEXPLAINED_PERCENT, unchanged."""
        moves = self.total("moves")
        unexplained = sum(self.transitions(name) for name in UNEXPLAINED)
        return 0 if moves == 0 else 10_000 * unexplained // moves

    def reasons(self) -> list[str]:
        """Shown with --detail (D9): why the model does not fit, each condition of
        ``fits`` that fails, in its order; or, for a fitting model, why it is not
        counted as an explanation (not_interleaved) or not conclusive (gap_limit),
        else ``fits``. It reads the same conditions as ``fits`` and decides nothing."""
        moves = self.total("moves")
        unexplained = sum(self.transitions(name) for name in UNEXPLAINED)
        failing = [
            code
            for code, failed in (
                ("no_datagrams", not self.order),
                ("coverage_below_min", self.coverage_bp < MIN_COVERAGE_BP),
                ("resets", self.transitions("reset") > 0),
                ("unexplained_above_max", unexplained * 100 > MAX_UNEXPLAINED_PERCENT * moves),
                ("short_subsequence", self.fragments > 0),
                ("unmodelled", self.unmodelled > 0),
            )
            if failed
        ]
        if failing:
            return failing
        notes = []
        if self.separation != "none" and not self.interleaved:
            notes.append("not_interleaved")
        if self.uncertain_or_forgotten:
            notes.append("gap_limit")
        return notes or ["fits"]


REASONS = (
    "fits",
    "no_datagrams",
    "coverage_below_min",
    "resets",
    "unexplained_above_max",
    "short_subsequence",
    "unmodelled",
    "not_interleaved",
    "gap_limit",
)


def new_models() -> list[Model]:
    return [Model(unit, separation) for separation in SEPARATIONS for unit in UNITS]


def group_partitions(models: list[Model]) -> None:
    """D8: models of the same unit and the same partition of the datagrams are one
    explanation. Each model keeps the index of the first such model; the partition
    digests are then discarded."""
    first: dict[tuple[str, bytes], int] = {}
    for index, model in enumerate(models):
        model.partition_group = first.setdefault((model.unit, model.partition_digest()), index)
    for model in models:
        model.discard_partition()


# --- Conclusion (D8) -----------------------------------------------------------

CONCLUSIONS = (
    "too_few_datagrams",
    "no_explanation_fits",
    "several_explanations_fit",
    "compatible_with_interleaving",
    "gap_limit_reached",
    "single_sequence_per_record",
    "single_sequence_per_datagram",
    "interleaved_by_source_port",
    "interleaved_by_sampling_mode",
    "interleaved_by_sampling_interval",
)
EVIDENCE = ("conclusive", "insufficient")
LOSS_CAUSES = ("none", "real_or_capture", "undetermined")


@dataclass(frozen=True)
class Conclusion:
    conclusion: str
    evidence: str = "insufficient"
    loss_cause: str = "undetermined"
    unit: str | None = None  # only for an interleaving


def explanations(models: list[Model]) -> list[Model]:
    """D8: the distinct explanations among the fitting models, each named by its
    simplest model (the order of SEPARATIONS, chains last). A separated model
    counts only when it is interleaved (D5); the unseparated one always counts."""
    named: dict[int, Model] = {}
    for model in models:  # in the order separation x unit: the simplest first
        if model.fits and (model.separation == "none" or model.interleaved):
            named.setdefault(model.partition_group, model)
    return list(named.values())


def conclude(datagrams: int, models: list[Model]) -> Conclusion:
    """D8, the rules in order. Losses never choose between models."""
    if datagrams < MIN_FLOW_DATAGRAMS:
        return Conclusion("too_few_datagrams")
    found = explanations(models)
    if not found:
        return Conclusion("no_explanation_fits")
    if len(found) > 1:
        return Conclusion("several_explanations_fit")
    (model,) = found
    if model.separation == "chains":
        return Conclusion("compatible_with_interleaving")
    if model.uncertain_or_forgotten:
        return Conclusion("gap_limit_reached")
    cause = "real_or_capture" if model.lost else "none"
    if model.separation == "none":
        return Conclusion(f"single_sequence_{model.unit}", "conclusive", cause)
    return Conclusion(f"interleaved_{model.separation}", "conclusive", cause, model.unit)


@dataclass
class FlowSequence:
    """One sequence flow of one file: counts only (D4, D7)."""

    number: int
    datagrams: int = 0
    records: int = 0
    gaps: Counter[str] = field(default_factory=Counter)
    anomalies: Counter[str] = field(default_factory=Counter)
    current: CurrentRule = field(default_factory=CurrentRule)
    models: list[Model] = field(default_factory=new_models)
    conclusion: Conclusion = field(default_factory=lambda: Conclusion("too_few_datagrams"))
    detailed: bool = False  # D10, set when the file ends
    # On arrival.
    _previous: Datagram | None = None
    _recent: deque[tuple[int, bytes, int]] = field(default_factory=deque)
    _seen: Counter[tuple[int, bytes, int]] = field(default_factory=Counter)
    _seen_contents: Counter[tuple[int, bytes]] = field(default_factory=Counter)
    _seen_sequences: Counter[int] = field(default_factory=Counter)
    # After resolution: the last accepted datagram and the highest sequence.
    _last: Datagram | None = None
    _highest: int | None = None
    _pending: list[Datagram] = field(default_factory=list)

    def add(self, dg: Datagram) -> None:
        self.datagrams += 1
        self.records += dg.count
        repeat = self._repeat(dg)
        d = self.current.observe(dg.sequence, dg.count, dg.uptime)
        self.gaps["first" if d is None else gap_range(d)] += 1
        if repeat == "duplicates":
            self.anomalies[repeat] += 1
            return  # exact duplicates take part in nothing else, models included
        if repeat == "cross_port_identical":
            dg = replace(dg, identical=True)
        for model in self.models:  # reused sequences reach them as overlaps
            model.add(dg)
        if repeat is not None:
            self.anomalies[repeat] += 1
            return  # reused sequences take no part in the steps, order or resolution
        self._steps(dg)
        self._resolve_feed(dg)

    def finish(self) -> None:
        """End of file: a pending jump is resolved with what followed it, then every
        datagram, digest and sequence kept in memory is discarded; counts remain."""
        while self._pending:
            self._resolve()
        for model in self.models:
            model.finish()
        group_partitions(self.models)
        self.conclusion = conclude(self.datagrams, self.models)
        self._recent.clear()
        self._seen.clear()
        self._seen_contents.clear()
        self._seen_sequences.clear()
        self._previous = self._last = self._highest = None

    # -- on arrival ---------------------------------------------------------------

    def _repeat(self, dg: Datagram) -> str | None:
        """``duplicates`` (same sequence, content and source port),
        ``cross_port_identical`` (the same from another source port) or
        ``sequence_reused`` (other content) against the window, or None."""
        key = (dg.sequence, dg.digest, dg.source_port)
        found = None
        if self._seen[key]:
            found = "duplicates"
        elif self._seen_contents[key[:2]]:
            found = "cross_port_identical"
        elif self._seen_sequences[dg.sequence]:
            found = "sequence_reused"
        if found != "duplicates":
            self._recent.append(key)
            self._seen[key] += 1
            self._seen_contents[key[:2]] += 1
            self._seen_sequences[dg.sequence] += 1
            if len(self._recent) > DIGEST_WINDOW:
                old = self._recent.popleft()
                self._seen[old] -= 1
                self._seen_contents[old[:2]] -= 1
                self._seen_sequences[old[0]] -= 1
        return found

    def _steps(self, dg: Datagram) -> None:
        previous = self._previous
        self._previous = dg
        if previous is None:
            return
        wrapped, back = uptime_step(previous.uptime, dg.uptime)
        if wrapped:
            self.anomalies["uptime_wrap"] += 1
        elif back:
            self.anomalies["uptime_back"] += 1
            if back > MAX_LATE_UPTIME_MS:
                self.anomalies["uptime_back_over_60s"] += 1
        if dg.sequence < previous.sequence and 0 < (dg.sequence - previous.sequence) % MODULUS <= (
            MAX_LOSS + MAX_RECORDS
        ):
            self.anomalies["sequence_wrap"] += 1

    # -- joint backward jumps (D7) ---------------------------------------------------

    def _candidate(self, dg: Datagram) -> bool:
        last = self._last
        if last is None:
            return False
        d = _signed(dg.sequence - (last.sequence + last.count))
        wrapped, back = uptime_step(last.uptime, dg.uptime)
        return d < -MAX_LATE and not wrapped and back > MAX_LATE_UPTIME_MS

    def _resolve_feed(self, dg: Datagram) -> None:
        if self._pending:
            self._pending.append(dg)
            if len(self._pending) > LOOKAHEAD:
                self._resolve()
        elif self._candidate(dg):
            self._pending.append(dg)
        else:
            self._accept(dg)

    def _resolve(self) -> None:
        candidate, following = self._pending[0], self._pending[1:]
        self._pending = []
        outcome = resolve_jump(candidate, self._last, following)
        if outcome == "restart":
            self.anomalies["restarts"] += 1
            self._last, self._highest = candidate, candidate.sequence
        elif outcome == "late":
            self.anomalies["late"] += 1
        else:
            self.anomalies["restarts_ambiguous"] += 1
        for dg in following:  # they may hold another candidate
            self._resolve_feed(dg)

    def _accept(self, dg: Datagram) -> None:
        if self._highest is not None and _signed(dg.sequence - self._highest) < 0:
            self.anomalies["late"] += 1
        else:
            self._highest = dg.sequence
        self._last = dg


def continues(origin: Datagram, following: list[Datagram], *, per_datagram: bool = False) -> bool:
    """Whether the datagrams follow ``origin`` in sequence and in time (D7).

    For each one, d = sequence - (previous sequence + previous step), modulo 2**32,
    where the step is the previous datagram's record count (per record) or 1 (per
    datagram). It must be 0 to 30 records (at most one lost datagram of the
    NetFlow v5 maximum of 30 records) or 0 to 1 datagram, and sys_uptime must not
    go back (a wrap is not back).
    """
    tolerance = 1 if per_datagram else MAX_RECORDS
    previous = origin
    for dg in following:
        step = 1 if per_datagram else previous.count
        d = (dg.sequence - (previous.sequence + step)) % MODULUS
        wrapped, back = uptime_step(previous.uptime, dg.uptime)
        if d > tolerance or (back and not wrapped):
            return False
        previous = dg
    return True


def resolve_jump(
    candidate: Datagram,
    last: Datagram | None,
    following: list[Datagram],
    *,
    per_datagram: bool = False,
) -> str:
    """``restart``, ``late`` or ``ambiguous`` for a joint backward jump (D7): the
    following datagrams continue from the candidate, or from the last datagram
    accepted before it. Both, neither, or nothing following: ambiguous."""
    if not following or last is None:
        return "ambiguous"
    restart = continues(candidate, following, per_datagram=per_datagram)
    late = continues(last, following, per_datagram=per_datagram)
    if restart == late:
        return "ambiguous"
    return "restart" if restart else "late"


@dataclass
class FileSequences:
    """The sequence flows of one file, by number, and the datagrams not tracked."""

    flows: list[FlowSequence] = field(default_factory=list)
    untracked_datagrams: int = 0  # of flows beyond MAX_TRACKED_FLOWS, in no flow count
    untracked_records: int = 0
    _keys: dict[tuple[int, int, int, int], FlowSequence] = field(default_factory=dict)
    _sources: dict[bytes, int] = field(default_factory=dict)
    _ports: dict[int, int] = field(default_factory=dict)
    _source_ports: dict[int, int] = field(default_factory=dict)

    @staticmethod
    def _ordinal[T](table: dict[T, int], value: T) -> int:
        return table.setdefault(value, len(table) + 1)

    def add(self, data: bytes, source: bytes, source_port: int, destination_port: int) -> None:
        """One well-formed NetFlow v5 datagram (the caller checked it)."""
        (_, count, uptime, _, _, sequence, engine_type, engine_id, sampling) = (
            NETFLOW_HEADER.unpack_from(data)
        )
        source_key = self._sources.get(source)
        port_key = self._ports.get(destination_port)
        key = (source_key or 0, port_key or 0, engine_type, engine_id)
        flow = self._keys.get(key) if source_key and port_key else None
        if flow is None:
            if len(self.flows) >= MAX_TRACKED_FLOWS:
                self.untracked_datagrams += 1
                self.untracked_records += count
                return
            key = (
                self._ordinal(self._sources, source),
                self._ordinal(self._ports, destination_port),
                engine_type,
                engine_id,
            )
            flow = FlowSequence(len(self.flows) + 1)
            self._keys[key] = flow
            self.flows.append(flow)
        flow.add(
            Datagram(
                sequence,
                count,
                uptime,
                self._ordinal(self._source_ports, source_port),
                sampling >> 14,
                sampling & 0x3FFF,
                hashlib.blake2b(data, digest_size=8).digest(),
            )
        )

    @property
    def flow_limit_reached(self) -> bool:
        """Datagrams of flows beyond the bound were counted but not analysed: the
        conclusions of the analysed flows say nothing about them (D3)."""
        return self.untracked_datagrams > 0

    def finish(self) -> None:
        """End of file: flows resolved and concluded, the flows to detail chosen
        (D10), digests and ordinals discarded (D2, D4)."""
        for flow in self.flows:
            flow.finish()
        ranked = sorted(self.flows, key=lambda f: (-anomaly_score(f), f.number))
        for flow in ranked[:MAX_DETAILED_FLOWS]:
            flow.detailed = True
        self._keys.clear()
        self._sources.clear()
        self._ports.clear()
        self._source_ports.clear()

    @property
    def detailed(self) -> list[FlowSequence]:
        """The detailed flows, in flow-number order."""
        return [flow for flow in self.flows if flow.detailed]

    def totals(self) -> dict[str, int]:
        """D9: the file totals, over every flow, detailed or not."""
        detailed = len(self.detailed)
        return {
            "flows": len(self.flows),
            "flows_detailed": detailed,
            "flows_not_detailed": len(self.flows) - detailed,
            "flow_limit_reached": int(self.flow_limit_reached),
            "untracked_datagrams": self.untracked_datagrams,
            "untracked_records": self.untracked_records,
            "datagrams": sum(f.datagrams for f in self.flows) + self.untracked_datagrams,
            "records": sum(f.records for f in self.flows) + self.untracked_records,
            "apparently_lost_records_current_rule": sum(f.current.printed_lost for f in self.flows),
            **{
                name: sum(f.anomalies[name] for f in self.flows)
                for name in ("duplicates", "late", "restarts", "restarts_ambiguous")
            },
        }


def anomaly_score(flow: FlowSequence) -> int:
    """D10: 0 for a flow with nothing to show; otherwise the number of anomalous
    events: the anomaly counts (D4), plus one for apparent loss by the current rule,
    plus one for a conclusion other than a lossless single sequence per record
    (ambiguous conclusions, no explanation, the gap limit), plus one for each limit
    or uncertainty reached by any model: unmodelled datagrams, uncertain and
    uncertain_start transitions. The apparent loss is the current rule's only: the
    losses of models are never read here, because the per-datagram models of a
    per-record exporter always show them and no model is chosen without a
    conclusive explanation."""
    score = sum(flow.anomalies[name] for name in ANOMALIES)
    score += flow.current.lost > 0
    score += flow.conclusion != Conclusion("single_sequence_per_record", "conclusive", "none")
    # Limits and uncertainty of the diagnostic, in any model.
    score += any(m.unmodelled for m in flow.models)
    score += any(m.transitions("uncertain") for m in flow.models)
    score += any(m.transitions("uncertain_start") for m in flow.models)
    return score


def netflow_well_formed(data: bytes) -> bool:
    """The census's NetFlow v5 checks: a header, 1 to 30 records, the exact length."""
    if len(data) < 24:
        return False
    (count,) = struct.unpack_from("!H", data, 2)
    return 1 <= count <= MAX_RECORDS and len(data) == 24 + 48 * count


# --- Census ------------------------------------------------------------------


class FileError(Exception):
    """A file that cannot be counted, named by its position only (D11)."""

    def __init__(self, position: int, reason: str) -> None:
        super().__init__(f"file {position}: {reason}")


def census(paths: list[Path]) -> tuple[Counter[str], NetflowCensus, list[FileSequences]]:
    """Counts over every file, and the sequence diagnostic of each file;
    raises FileError, whose message holds only fixed text and the position."""
    totals: Counter[str] = Counter()
    netflow = NetflowCensus()
    sequences: list[FileSequences] = []
    for position, path in enumerate(paths, start=1):
        totals["files"] += 1
        current = FileSequences()
        sequences.append(current)
        try:
            _count_file(path, totals, netflow, current)
        except flow_pcap.UnsupportedFile as exc:  # its messages are fixed text
            raise FileError(position, f"unsupported file: {exc}") from None
        except OSError:  # its text can hold the path
            raise FileError(position, "unreadable file") from None
        current.finish()
    return totals, netflow, sequences


def _count_file(
    path: Path, totals: Counter[str], netflow: NetflowCensus, current: FileSequences
) -> None:
    for record in flow_pcap.iterate(path, endpoints=True):
        totals["packets"] += 1
        if record.kind == "non_udp":
            totals["non_udp_packets"] += 1
        elif record.kind == "fragment":
            totals["ip_fragments"] += 1
        elif record.kind == "truncated":
            totals["truncated_records"] += 1
        else:
            assert record.payload is not None  # noqa: S101 - kind "udp" carries it
            totals["udp_datagrams"] += 1
            label = classify(record.payload)
            totals[f"protocol {label}"] += 1
            if label == "sflow/5":
                samples = sflow_samples(record.payload)
                if samples is None:
                    totals["sflow/5 malformed_datagrams"] += 1
                else:
                    for name, n in samples.items():
                        totals[f"sflow/5 {name}"] += n
            elif label == "netflow/5":
                netflow.add(record.payload)
                if netflow_well_formed(record.payload):
                    assert record.source is not None  # noqa: S101 - endpoints were asked
                    assert record.source_port is not None  # noqa: S101
                    assert record.destination_port is not None  # noqa: S101
                    current.add(
                        record.payload,
                        record.source,
                        record.source_port,
                        record.destination_port,
                    )


def render(totals: Counter[str], netflow: NetflowCensus | None = None) -> str:
    """The fixed output format: one ``label: number`` per line, always every label;
    then one line per NetFlow v5 sampling mode and interval seen."""
    lines = [f"files: {totals['files']}"]
    lines += [f"{name}: {totals[name]}" for name in RECORD_FIELDS]
    lines += [f"protocol {label}: {totals[f'protocol {label}']}" for label in LABELS]
    lines += [f"sflow/5 {name}: {totals[f'sflow/5 {name}']}" for name in SFLOW_FIELDS]
    lines += (netflow or NetflowCensus()).lines()
    return "\n".join(lines)


# --- Sequence section (D9) -------------------------------------------------------

SECTION = "netflow/5 sequence"
MAX_SUBSEQUENCE_LINES = 8  # with --detail, the rest added up as "other"
VOCABULARY = frozenset(("experimental", *CONCLUSIONS, *EVIDENCE, *LOSS_CAUSES, *UNITS, *REASONS))
TOTAL_FIELDS = (
    "flows",
    "flows_detailed",
    "flows_not_detailed",
    "flow_limit_reached",
    "untracked_datagrams",
    "untracked_records",
    "datagrams",
    "records",
    "apparently_lost_records_current_rule",
    "duplicates",
    "late",
    "restarts",
    "restarts_ambiguous",
)


def _fields(values: dict[str, int]) -> str:
    return " ".join(f"{name}={value}" for name, value in values.items())


def _loss_bp(received: int, lost: int) -> int:
    return 0 if received + lost == 0 else 10_000 * lost // (received + lost)


def _model_label(model: Model) -> str:
    label = f"model {model.unit} {model.separation}"
    return label + " heuristic" if model.separation == "chains" else label


def _lost_name(model: Model) -> str:
    return "apparently_lost_datagrams" if model.per_datagram else "apparently_lost_records"


def _subsequence_lines(prefix: str, model: Model) -> list[str]:
    """Up to 8 subsequences in order of first appearance, then the rest added up.
    Numbered by appearance: the values that separate them are never printed."""
    groups = [(str(n), [sub]) for n, sub in enumerate(model.order[:MAX_SUBSEQUENCE_LINES], 1)]
    if len(model.order) > MAX_SUBSEQUENCE_LINES:
        groups.append(("other", model.order[MAX_SUBSEQUENCE_LINES:]))
    out = []
    for name, subs in groups:
        received, lost = sum(s.received for s in subs), sum(s.lost for s in subs)
        values = {
            "datagrams": sum(s.datagrams for s in subs),
            "records": sum(s.records for s in subs),
            _lost_name(model): lost,
            "loss_bp": _loss_bp(received, lost),
        }
        out.append(f"{prefix} {_model_label(model)} subsequence {name}: {_fields(values)}")
    return out


def flow_lines(prefix: str, flow: FlowSequence, *, detail: bool) -> list[str]:
    p = f"{prefix} flow {flow.number}"
    counts = {
        "datagrams": flow.datagrams,
        "records": flow.records,
        "apparently_lost_records_current_rule": flow.current.printed_lost,
    }
    out = [
        f"{p} counts: {_fields(counts)}",
        f"{p} gaps: {_fields({name: flow.gaps[name] for name in ('first', *GAP_RANGES)})}",
        f"{p} anomalies: {_fields({name: flow.anomalies[name] for name in ANOMALIES})}",
    ]
    for model in flow.models:
        values = {
            "subsequences": len(model.order),
            _lost_name(model): model.lost,
            "coverage_bp": model.coverage_bp,
            "unexplained_bp": model.unexplained_bp,
            "fits": int(model.fits),
        }
        out.append(f"{p} {_model_label(model)}: {_fields(values)}")
    c = flow.conclusion
    out += [f"{p} conclusion: {c.conclusion}", f"{p} evidence: {c.evidence}"]
    out.append(f"{p} loss_cause: {c.loss_cause}")
    if c.unit is not None:
        out.append(f"{p} conclusion unit: {c.unit}")
    if not detail:
        return out
    rule = {"out_of_order": flow.current.out_of_order, "restarts": flow.current.restarts}
    out.append(f"{p} current_rule: {_fields(rule)}")
    for model in flow.models:
        values = {
            "resets": model.transitions("reset"),
            "overlaps": model.transitions("overlap"),
            "uncertain": model.transitions("uncertain"),
            "uncertain_start": model.transitions("uncertain_start"),
            "ambiguous": model.transitions("ambiguous"),
            "cross_port_identical": model.cross_port_identical,
            "unmodelled": model.unmodelled,
            "gaps_forgotten": model.total("gaps_forgotten"),
            "interleaved": int(model.interleaved),
        }
        if model.separation == "chains":
            values["fragments"] = model.fragments
        out.append(f"{p} {_model_label(model)} detail: {_fields(values)}")
        out += [f"{p} {_model_label(model)} reason: {code}" for code in model.reasons()]
        out += _subsequence_lines(p, model)
    return out


def sequence_lines(sequences: list[FileSequences], *, detail: bool = False) -> list[str]:
    """The diagnostic section, after the existing lines: the experimental criteria,
    then per file (by position) its totals and its detailed flows (D9)."""
    out = [f"{SECTION} criteria: experimental"]
    out += [f"{SECTION} criterion {name}: {value}" for name, value in CRITERIA]
    for position, found in enumerate(sequences, start=1):
        prefix = f"{SECTION} file {position}"
        totals = found.totals()
        out.append(f"{prefix} totals: {_fields({name: totals[name] for name in TOTAL_FIELDS})}")
        for flow in found.detailed:
            out += flow_lines(prefix, flow, detail=detail)
    return out


USAGE = "usage: flow_census.py [--detail] FILE [FILE...]"


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    detail = "--detail" in args
    files = [a for a in args if a != "--detail"]
    if not files or any(a.startswith("-") for a in files):
        print(USAGE, file=sys.stderr)  # never echoes an argument
        return 2
    try:
        totals, netflow, sequences = census([Path(a) for a in files])
        text = render(totals, netflow) + "\n" + "\n".join(sequence_lines(sequences, detail=detail))
    except FileError as exc:
        print(exc, file=sys.stderr)
        return 2
    except Exception:  # D11: no traceback, it could hold a path
        print("internal error", file=sys.stderr)
        return 3
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

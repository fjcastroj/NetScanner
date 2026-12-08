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
interface number, timestamp or payload byte, and opens no socket. Standard
library only; it imports nothing from NetScanner, so ``classify`` is a copy
of ``netscanner.sflow.classify.classify`` (a test checks that they agree).

Usage: python scripts/flow_census.py FILE [FILE...]
Exit codes: 0 counted (also with truncated or malformed data); 2 unsupported
or unreadable file.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from collections import Counter, deque
from dataclasses import dataclass, field
from pathlib import Path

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


class CurrentRule:
    """A copy of the receiver's rule (netscanner.netflow.sequence), for one flow."""

    def __init__(self) -> None:
        self.known: tuple[int, int] | None = None  # next sequence, last uptime
        self.lost = 0  # signed: late datagrams take their flows back
        self.out_of_order = 0
        self.restarts = 0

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


@dataclass
class FlowSequence:
    """One sequence flow of one file: counts only (D4, D7)."""

    number: int
    datagrams: int = 0
    records: int = 0
    gaps: Counter[str] = field(default_factory=Counter)
    anomalies: Counter[str] = field(default_factory=Counter)
    current: CurrentRule = field(default_factory=CurrentRule)
    # On arrival.
    _previous: Datagram | None = None
    _recent: deque[tuple[int, bytes]] = field(default_factory=deque)
    _seen: Counter[tuple[int, bytes]] = field(default_factory=Counter)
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
        if repeat is not None:
            self.anomalies[repeat] += 1
            return  # repeats take no part in the steps, the order or the resolution
        self._steps(dg)
        self._resolve_feed(dg)

    def finish(self) -> None:
        """End of file: a pending jump is resolved with what followed it, then every
        datagram, digest and sequence kept in memory is discarded; counts remain."""
        while self._pending:
            self._resolve()
        self._recent.clear()
        self._seen.clear()
        self._seen_sequences.clear()
        self._previous = self._last = self._highest = None

    # -- on arrival ---------------------------------------------------------------

    def _repeat(self, dg: Datagram) -> str | None:
        """``duplicates`` or ``sequence_reused`` against the window, or None."""
        key = (dg.sequence, dg.digest)
        found = None
        if self._seen[key]:
            found = "duplicates"
        elif self._seen_sequences[dg.sequence]:
            found = "sequence_reused"
        if found != "duplicates":
            self._recent.append(key)
            self._seen[key] += 1
            self._seen_sequences[dg.sequence] += 1
            if len(self._recent) > DIGEST_WINDOW:
                old = self._recent.popleft()
                self._seen[old] -= 1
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
        """End of file: flows resolved, digests and ordinals discarded (D2, D4)."""
        for flow in self.flows:
            flow.finish()
        self._keys.clear()
        self._sources.clear()
        self._ports.clear()
        self._source_ports.clear()


def netflow_well_formed(data: bytes) -> bool:
    """The census's NetFlow v5 checks: a header, 1 to 30 records, the exact length."""
    if len(data) < 24:
        return False
    (count,) = struct.unpack_from("!H", data, 2)
    return 1 <= count <= MAX_RECORDS and len(data) == 24 + 48 * count


# --- Census ------------------------------------------------------------------


def census(paths: list[Path]) -> tuple[Counter[str], NetflowCensus, list[FileSequences]]:
    """Counts over every file, and the sequence diagnostic of each file;
    raises flow_pcap.UnsupportedFile or OSError."""
    totals: Counter[str] = Counter()
    netflow = NetflowCensus()
    sequences: list[FileSequences] = []
    for path in paths:
        totals["files"] += 1
        current = FileSequences()
        sequences.append(current)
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
        current.finish()
    return totals, netflow, sequences


def render(totals: Counter[str], netflow: NetflowCensus | None = None) -> str:
    """The fixed output format: one ``label: number`` per line, always every label;
    then one line per NetFlow v5 sampling mode and interval seen."""
    lines = [f"files: {totals['files']}"]
    lines += [f"{name}: {totals[name]}" for name in RECORD_FIELDS]
    lines += [f"protocol {label}: {totals[f'protocol {label}']}" for label in LABELS]
    lines += [f"sflow/5 {name}: {totals[f'sflow/5 {name}']}" for name in SFLOW_FIELDS]
    lines += (netflow or NetflowCensus()).lines()
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if not args or any(a.startswith("-") for a in args):
        print("usage: flow_census.py FILE [FILE...]", file=sys.stderr)
        return 2
    try:
        totals, netflow, _ = census([Path(a) for a in args])
    except flow_pcap.UnsupportedFile as exc:
        print(f"unsupported file: {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("unreadable file", file=sys.stderr)
        return 2
    print(render(totals, netflow))
    return 0


if __name__ == "__main__":
    sys.exit(main())

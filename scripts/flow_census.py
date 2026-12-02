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

import struct
import sys
from collections import Counter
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


# --- Census ------------------------------------------------------------------


def census(paths: list[Path]) -> tuple[Counter[str], NetflowCensus]:
    """Counts over every file; raises flow_pcap.UnsupportedFile or OSError."""
    totals: Counter[str] = Counter()
    netflow = NetflowCensus()
    for path in paths:
        totals["files"] += 1
        for record in flow_pcap.iterate(path):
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
    return totals, netflow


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
        totals, netflow = census([Path(a) for a in args])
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

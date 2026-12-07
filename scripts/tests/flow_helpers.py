# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Shared by the tests of the sFlow generator and the census and replay tools."""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, replace
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "scripts", REPO / "lab" / "sflow"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import generate as gen  # noqa: E402
import netflow as nfgen  # noqa: E402

BASE_NS = 1_700_000_000 * 10**9
LINE = re.compile(r"[a-z0-9_/ ]+: \d+")


def write(path: Path, records: list[tuple[int, bytes]], **kwargs: object) -> Path:
    with path.open("wb") as fh:
        gen.write_pcap(fh, records, **kwargs)  # type: ignore[arg-type]
    return path


def udp_records(
    payloads: list[bytes],
    *,
    linktype: int = gen.LINKTYPE_ETHERNET,
    step_ns: int = 10**9,
    ipv6: bool = False,
) -> list[tuple[int, bytes]]:
    return [
        (BASE_NS + n * step_ns, gen.link_frame(gen.udp_ip(p, ipv6_transport=ipv6), linktype))
        for n, p in enumerate(payloads)
    ]


def identifying_tokens(payloads: list[bytes]) -> list[str]:
    """Every address, port and payload fragment a tool's output must never show."""
    tokens = [
        gen.CAPTURE_SRC,
        gen.CAPTURE_DST,
        gen.CAPTURE_SRC6,
        gen.CAPTURE_DST6,
        gen.AGENT,
        "50000",
        "6343",
        "1700000000",
        "NETSCANNER",
    ]
    tokens += [f.src for f in gen.FLOWS] + [f.dst for f in gen.FLOWS]
    tokens += [p[:8].hex() for p in payloads]
    return tokens


# --- NetFlow v5 captures with chosen endpoints (add-netflow-sequence-census) ---------

NETFLOW_COLLECTOR = "198.51.100.60"  # documentation addresses only
NETFLOW_COLLECTOR6 = "2001:db8::60"
NETFLOW_EXPORTER = "192.0.2.70"


@dataclass(frozen=True)
class Sent:
    """One NetFlow datagram as the capture sees it: payload and UDP endpoints."""

    payload: bytes
    source: str = NETFLOW_EXPORTER
    source_port: int = 50123
    destination_port: int = 2055


def netflow_records(
    sent: list[Sent], *, linktype: int = gen.LINKTYPE_ETHERNET, step_ns: int = 10**8
) -> list[tuple[int, bytes]]:
    """pcap records in the given order, ``step_ns`` apart, built with the generator."""
    out = []
    for n, s in enumerate(sent):
        segment = gen.udp(s.source_port, s.destination_port, s.payload)
        if ":" in s.source:
            packet = gen.ipv6(s.source, NETFLOW_COLLECTOR6, 17, segment)
        else:
            packet = gen.ipv4(s.source, NETFLOW_COLLECTOR, 17, segment)
        out.append((BASE_NS + n * step_ns, gen.link_frame(packet, linktype)))
    return out


def netflow_sequence(
    counts: list[int],
    *,
    start: int = 0,
    per_datagram: bool = False,
    uptime_ms: int = nfgen.UPTIME0,
    uptime_step_ms: int = 1000,
    engine_type: int = 0,
    engine_id: int = 0,
    mode: int = 0,
    interval: int = 0,
) -> list[bytes]:
    """A lossless sequence: one datagram per entry of ``counts`` with that many
    valid records. The sequence advances by the count, or by 1 with
    ``per_datagram``; ``sys_uptime`` by ``uptime_step_ms``. Both wrap at 2**32."""
    out = []
    sequence, uptime = start, uptime_ms
    for n, count in enumerate(counts):
        flows = [
            replace(nfgen.SAMPLE_FLOWS[i % len(nfgen.SAMPLE_FLOWS)], first_ms=i, last_ms=i + 1)
            for i in range(count)
        ]
        out.append(
            nfgen.datagram(
                flows,
                uptime_ms=uptime,
                unix_secs=nfgen.UNIX0 + n,
                sequence=sequence,
                engine_type=engine_type,
                engine_id=engine_id,
                mode=mode,
                interval=interval,
            )
        )
        sequence += 1 if per_datagram else count
        uptime += uptime_step_ms
    return out

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Shared by the tests of the sFlow generator and the census and replay tools."""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
for extra in (REPO / "scripts", REPO / "lab" / "sflow"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

import generate as gen  # noqa: E402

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

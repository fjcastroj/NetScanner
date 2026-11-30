# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Replay the UDP datagrams of classic pcap files to a loopback port (D16).

Sends the payload of every complete UDP datagram, unchanged, keeping the
original time between datagrams, to a loopback address only: replayed
content never leaves the machine. The original addresses and ports are not
reproduced; the receiver identifies devices by the agent address inside the
payload. Prints counts and whole-second durations only, never an address,
port, timestamp or payload byte. Standard library only; it imports nothing
from NetScanner.

Usage: python scripts/flow_replay.py --target 127.0.0.1:PORT [--speed N] FILE...
Exit codes: 0 every datagram sent; 1 some send failed; 2 refused target or
unsupported file.
"""

from __future__ import annotations

import argparse
import ipaddress
import socket
import sys
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import flow_pcap

MAX_SPEED = 1000
NOT_ORIGINAL = (
    "note: timing is not the original one; not valid for the coherence check or the report"
)
SKIP_REASONS = ("non_udp", "fragment", "truncated")


class Refused(Exception):
    """A target or an argument that is not accepted. The message holds no content."""


@dataclass
class Result:
    files: int = 0
    sent: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    out_of_order: int = 0
    send_errors: int = 0
    original_ns: int = 0
    elapsed_s: float = 0.0
    speed: float = 1.0


def parse_target(value: str) -> tuple[str, int]:
    """``127.0.0.1:PORT`` or ``[::1]:PORT``; a loopback literal only, never a name."""
    host, sep, port_text = value.rpartition(":")
    if not sep:
        raise Refused("the target must be ADDRESS:PORT")
    host = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        address = ipaddress.ip_address(host)
        port = int(port_text)
    except ValueError:
        raise Refused("the target must be a loopback address and a port") from None
    if not address.is_loopback:
        raise Refused("only a loopback target is accepted")
    if not 1 <= port <= 65535:
        raise Refused("the port must be between 1 and 65535")
    return str(address), port


def ordered(paths: list[Path]) -> list[Path]:
    """Files by the timestamp of their first record; raises UnsupportedFile."""
    keyed = [(flow_pcap.first_timestamp(p), n, p) for n, p in enumerate(paths)]
    return [p for _, _, p in sorted(keyed)]


def _sender(sock: socket.socket, target: tuple[str, int]) -> Callable[[bytes], None]:
    def send(payload: bytes) -> None:
        sock.sendto(payload, target)

    return send


def replay(
    paths: list[Path],
    target: tuple[str, int],
    *,
    speed: float = 1.0,
    send: Callable[[bytes], None] | None = None,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> Result:
    """Send every complete UDP datagram on an absolute schedule from the first one."""
    if not 1 <= speed <= MAX_SPEED:
        raise Refused(f"the speed must be between 1 and {MAX_SPEED}")
    files = ordered(paths)
    result = Result(files=len(files), speed=speed)
    sock: socket.socket | None = None
    emit = send
    if emit is None:
        family = socket.AF_INET6 if ":" in target[0] else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        emit = _sender(sock, target)
    start = clock()
    first: int | None = None
    previous: int | None = None
    try:
        for path in files:
            for record in flow_pcap.iterate(path):
                if record.kind != "udp":
                    result.skipped[record.kind] += 1
                    continue
                ts = record.timestamp_ns
                if first is None:
                    first = previous = ts
                assert previous is not None  # noqa: S101 - set with first
                if ts < previous:
                    result.out_of_order += 1  # sent at once, the schedule is kept
                else:
                    previous = ts
                    delay = start + (ts - first) / 1e9 / speed - clock()
                    if delay > 0:
                        sleep(delay)
                try:
                    emit(record.payload or b"")
                    result.sent += 1
                except OSError:
                    result.send_errors += 1
    finally:
        if sock is not None:
            sock.close()
    result.original_ns = (previous - first) if first is not None and previous is not None else 0
    result.elapsed_s = clock() - start
    return result


def render(result: Result) -> str:
    lines = [
        f"files: {result.files}",
        f"datagrams_sent: {result.sent}",
        *(f"skipped {reason}: {result.skipped[reason]}" for reason in SKIP_REASONS),
        f"out_of_order: {result.out_of_order}",
        f"send_errors: {result.send_errors}",
        f"original_duration_s: {round(result.original_ns / 1e9)}",
        f"elapsed_s: {round(result.elapsed_s)}",
        f"speed: {result.speed:g}",
    ]
    if result.speed != 1:
        lines.append(NOT_ORIGINAL)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Replay flow datagrams to a loopback port.")
    parser.add_argument("--target", required=True)
    parser.add_argument("--speed", type=float, default=1.0)
    parser.add_argument("files", nargs="+", type=Path)
    args = parser.parse_args(argv)
    try:
        target = parse_target(args.target)  # before any file is opened
        result = replay(args.files, target, speed=args.speed)
    except Refused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except flow_pcap.UnsupportedFile as exc:
        print(f"unsupported file: {exc}", file=sys.stderr)
        return 2
    except OSError:
        print("unreadable file", file=sys.stderr)
        return 2
    print(render(result))
    return 1 if result.send_errors else 0


if __name__ == "__main__":
    sys.exit(main())

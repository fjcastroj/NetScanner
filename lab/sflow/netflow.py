# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Synthetic NetFlow v5 for the lab (add-netflow-v5-input design D13). SYNTHETIC.

Standard library only, and the sFlow generator beside it for pcap output.

- The builder: a 24-byte header and 48-byte records with every field under the
  caller's control, so the decoder tests build valid, truncated and
  inconsistent datagrams from the same code.
- The pattern: one export datagram per interval from lab-srx-01 (10.99.0.13),
  with flows wholly inside the interval (counted), one flow that crosses into
  the next interval (apportioned), TCP, UDP and ICMP, a spike interval, one
  datagram withheld every ``drop_every`` datagrams (lost flows), and an
  unsampled header or one with mode 1 and interval N. Every expected value is
  computed by ``expected_interval``.
- A second stream, for a second port: one small probe flow per interval with
  its own engine id and sequence, so that attribution by source address can be
  checked without changing the main pattern's numbers much.

Every address is a documentation one (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24); the interfaces are two ``ifIndex`` values that srx-01 holds.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path

EXPORTER = "10.99.0.13"  # lab-srx-01
VERSION = 5
HEADER_BYTES = 24
RECORD_BYTES = 48
MAX_RECORDS = 30
HEADER = struct.Struct("!HHIIIIBBH")
RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
MODE_NONE, MODE_DETERMINISTIC, MODE_RANDOM, MODE_RESERVED = 0, 1, 2, 3

IF_IN = 509  # srx-01 ge-0/0/0: every flow enters here
IF_OUT = 510  # srx-01 ge-0/0/1: and leaves here
INTERVAL = 60  # seconds; NETFLOW_GEN_INTERVAL
SPIKE_AFTER = 13  # regular intervals before one spike; NETFLOW_GEN_SPIKE_AFTER
SPIKE_FACTOR = 10
EXPORT_AT = 55  # seconds into each interval when its datagram leaves
UPTIME0 = 3_600_000  # the exporter's uptime (ms) at offset 0
UNIX0 = 1_700_000_000  # an invented exporter clock at offset 0 (offline use)
WEB_FLOWS = 27  # so that a regular datagram holds 30 records
MAIN_ENGINE, PROBE_ENGINE = 0, 1


def ipv4(address: str) -> bytes:
    return bytes(int(part) for part in address.split("."))


# --- The builder -----------------------------------------------------------------


@dataclass(frozen=True)
class Flow5:
    """One NetFlow v5 record; ``first_ms`` and ``last_ms`` are exporter uptime."""

    src: str
    dst: str
    input: int
    output: int
    packets: int
    octets: int
    first_ms: int
    last_ms: int
    src_port: int = 0
    dst_port: int = 0
    protocol: int = 6
    tcp_flags: int = 0x18
    tos: int = 0
    nexthop: str = "0.0.0.0"  # noqa: S104 - a NetFlow field, never bound
    src_as: int = 0
    dst_as: int = 0
    src_mask: int = 0
    dst_mask: int = 0


def record(f: Flow5) -> bytes:
    return RECORD.pack(
        ipv4(f.src),
        ipv4(f.dst),
        ipv4(f.nexthop),
        f.input,
        f.output,
        f.packets,
        f.octets,
        f.first_ms % 2**32,
        f.last_ms % 2**32,
        f.src_port,
        f.dst_port,
        0,  # pad1
        f.tcp_flags,
        f.protocol,
        f.tos,
        f.src_as,
        f.dst_as,
        f.src_mask,
        f.dst_mask,
        0,  # pad2
    )


def sampling_field(mode: int, interval: int) -> int:
    """Two bits of mode and fourteen bits of interval."""
    return (mode & 0x3) << 14 | (interval & 0x3FFF)


def datagram(
    flows: list[Flow5],
    *,
    uptime_ms: int,
    unix_secs: int,
    sequence: int,
    unix_nsecs: int = 0,
    engine_type: int = 0,
    engine_id: int = 0,
    mode: int = MODE_NONE,
    interval: int = 0,
    count: int | None = None,
) -> bytes:
    """A NetFlow v5 datagram; ``count`` other than ``len(flows)`` makes it inconsistent."""
    head = HEADER.pack(
        VERSION,
        len(flows) if count is None else count,
        uptime_ms % 2**32,
        unix_secs,
        unix_nsecs,
        sequence % 2**32,
        engine_type,
        engine_id,
        sampling_field(mode, interval),
    )
    return head + b"".join(record(f) for f in flows)


SAMPLE_FLOWS = (
    Flow5("192.0.2.10", "198.51.100.20", 1, 2, 10, 8000, 1000, 9000, 51000, 443, 6),
    Flow5("192.0.2.11", "198.51.100.53", 1, 2, 2, 150, 2000, 2000, 40000, 53, 17),
    Flow5("192.0.2.12", "203.0.113.1", 2, 1, 4, 336, 3000, 6000, 0, 0x0800, 1),
)


def sample_datagram(**kwargs: object) -> bytes:
    """Three records (TCP, UDP, ICMP) at uptime 10 s, unsampled, sequence 1."""
    args: dict[str, object] = {"uptime_ms": 10_000, "unix_secs": UNIX0, "sequence": 1}
    args.update(kwargs)
    return datagram(list(SAMPLE_FLOWS), **args)  # type: ignore[arg-type]


# --- The pattern --------------------------------------------------------------------


@dataclass(frozen=True)
class Flow:
    """A flow of the pattern, in seconds from the start of its interval."""

    label: str
    src: str
    dst: str
    src_port: int
    dst_port: int
    protocol: int
    packets: int
    octets: int
    start: float
    end: float  # may pass the end of the interval: the flow crosses into the next

    def protocol_key(self) -> str:
        if self.protocol == 6:
            return f"tcp/{min(self.src_port, self.dst_port)}"
        if self.protocol == 17:
            return f"udp/{min(self.src_port, self.dst_port)}"
        return "icmp"


def is_spike(k: int, spike_after: int = SPIKE_AFTER) -> bool:
    return k == spike_after


def interval_flows(k: int, spike_after: int = SPIKE_AFTER, interval: int = INTERVAL) -> list[Flow]:
    """The flows that start in interval k. Scaled with the interval length."""
    scale = interval / INTERVAL
    factor = SPIKE_FACTOR if is_spike(k, spike_after) else 1
    web = [
        Flow(
            "web", "192.0.2.10", "198.51.100.20", 51000 + n, 443, 6,
            20 * factor, 20_000 * factor, 5 * scale, 35 * scale,
        )
        for n in range(WEB_FLOWS)
    ]  # fmt: skip
    return [
        *web,
        Flow("dns", "192.0.2.11", "198.51.100.53", 40000, 53, 17, 4, 300, 10 * scale, 10 * scale),
        Flow("ping", "192.0.2.12", "203.0.113.1", 0, 0x0800, 1, 6, 504, 20 * scale, 50 * scale),
        # 40 s to 100 s: a third in interval k, two thirds in k + 1, exported in k + 1
        Flow("bulk", "192.0.2.13", "198.51.100.80", 52000, 8080, 6, 60, 90_000,
             40 * scale, 100 * scale),
    ]  # fmt: skip


def exported_flows(
    k: int, spike_after: int = SPIKE_AFTER, interval: int = INTERVAL
) -> list[tuple[int, Flow]]:
    """(interval it started in, flow) for the flows interval k's datagram exports:
    those that started in k and ended by the export time, and the long one of k - 1."""
    export = EXPORT_AT * interval / INTERVAL
    out = [(k, f) for f in interval_flows(k, spike_after, interval) if f.end <= export]
    if k > 0:
        out += [
            (k - 1, f)
            for f in interval_flows(k - 1, spike_after, interval)
            if f.end > export and f.end - interval <= export
        ]
    return out


@dataclass
class Emission:
    offset: float  # seconds from the start of the timeline
    payload: bytes
    records: int
    port: int = 0  # 0: the main target, 1: the second one


@dataclass
class Timeline:
    """Export datagrams of consecutive intervals, sequences running on."""

    interval: int = INTERVAL
    spike_after: int = SPIKE_AFTER
    sampling: int = 0  # 0: unsampled; N: mode 1, interval N
    drop_every: int = 0
    probe: bool = False
    unix0: int = UNIX0
    sequence: int = 0
    probe_sequence: int = 0
    datagrams: int = 0
    dropped_flows: int = 0
    _withheld: list[int] = field(default_factory=list)

    def _flow5(self, k: int, f: Flow) -> Flow5:
        base = UPTIME0 + k * self.interval * 1000
        return Flow5(
            f.src, f.dst, IF_IN, IF_OUT, f.packets, f.octets,
            base + round(f.start * 1000), base + round(f.end * 1000),
            f.src_port, f.dst_port, f.protocol,
        )  # fmt: skip

    def _header(self, offset: float) -> dict[str, int]:
        return {
            "uptime_ms": UPTIME0 + round(offset * 1000),
            "unix_secs": self.unix0 + int(offset),
            "unix_nsecs": round((offset % 1) * 1e9),
            "mode": MODE_DETERMINISTIC if self.sampling else MODE_NONE,
            "interval": self.sampling,
        }

    def interval_emissions(self, k: int) -> list[Emission]:
        """Interval k's datagrams; call for k = 0, 1, 2… in turn."""
        offset = k * self.interval + EXPORT_AT * self.interval / INTERVAL
        flows = [
            self._flow5(start, f) for start, f in exported_flows(k, self.spike_after, self.interval)
        ]
        out = []
        for i in range(0, len(flows), MAX_RECORDS):
            chunk = flows[i : i + MAX_RECORDS]
            payload = datagram(
                chunk, sequence=self.sequence, engine_id=MAIN_ENGINE, **self._header(offset)
            )
            self.sequence += len(chunk)
            self.datagrams += 1
            if self.drop_every and self.datagrams % self.drop_every == 0:
                self.dropped_flows += len(chunk)
                self._withheld.append(k)
                continue
            out.append(Emission(offset, payload, len(chunk)))
        if self.probe:
            probe = Flow("probe", "192.0.2.99", "198.51.100.99", 40009, 9, 17, 1, 100, 30, 30)
            payload = datagram(
                [self._flow5(k, probe)],
                sequence=self.probe_sequence,
                engine_id=PROBE_ENGINE,
                **self._header(offset),
            )
            self.probe_sequence += 1
            out.append(Emission(offset, payload, 1, port=1))
        return out

    @property
    def withheld(self) -> list[int]:
        """The intervals whose (main) datagram was withheld."""
        return list(self._withheld)


@dataclass(frozen=True)
class Expected:
    """What the receiver keeps for traffic interval k of the main stream, unscaled."""

    counted_bytes: int  # flows wholly inside interval k
    counted_packets: int
    apportioned_bytes: int  # parts of flows crossing a boundary that fall in k
    apportioned_packets: int
    senders: dict[str, int] = field(default_factory=dict)  # all bases together
    protocols: dict[str, int] = field(default_factory=dict)


def split(total: int, overlaps_ms: list[int], span_ms: int) -> list[int]:
    """Integer parts of ``total`` in proportion to the overlaps of a span, as the
    receiver computes them: floor for every part but the last, which takes the rest."""
    parts = [total * o // span_ms for o in overlaps_ms[:-1]]
    return [*parts, total - sum(parts)]


def expected_interval(k: int, spike_after: int = SPIKE_AFTER, interval: int = INTERVAL) -> Expected:
    """Interval k's values when every datagram up to k + 1 arrived (none withheld)."""
    counted = counted_p = apportioned = apportioned_p = 0
    senders: dict[str, int] = {}
    protocols: dict[str, int] = {}

    def add(f: Flow, octets: int) -> None:
        senders[f.src] = senders.get(f.src, 0) + octets
        protocols[f.protocol_key()] = protocols.get(f.protocol_key(), 0) + octets

    for start_k in (k - 1, k):
        if start_k < 0:
            continue
        for f in interval_flows(start_k, spike_after, interval):
            begin, end = start_k * interval + f.start, start_k * interval + f.end
            if begin >= k * interval and end < (k + 1) * interval:
                if start_k == k:
                    counted += f.octets
                    counted_p += f.packets
                    add(f, f.octets)
                continue
            if end <= k * interval or begin >= (k + 1) * interval:
                continue
            span = round((end - begin) * 1000)
            first = round(((start_k + 1) * interval - begin) * 1000)
            octets = split(f.octets, [first, span - first], span)
            packets = split(f.packets, [first, span - first], span)
            n = 0 if start_k == k else 1
            apportioned += octets[n]
            apportioned_p += packets[n]
            add(f, octets[n])
    return Expected(counted, counted_p, apportioned, apportioned_p, senders, protocols)


# --- Command line ---------------------------------------------------------------------


def _target(value: str) -> tuple[str, int]:
    host, _, port = value.rpartition(":")
    return host.strip("[]"), int(port.split("-")[0])


def lab_capture(intervals: int = 1, **kwargs: object) -> list[tuple[int, bytes]]:
    """The main stream as pcap records, through the sFlow generator's pcap writer."""
    import generate

    timeline = Timeline(**kwargs)  # type: ignore[arg-type]
    base = UNIX0 * 10**9
    out = []
    for k in range(intervals):
        for e in timeline.interval_emissions(k):
            frame = generate.link_frame(
                generate.udp_ip(e.payload, dport=2055), generate.LINKTYPE_ETHERNET
            )
            out.append((base + round(e.offset * 10**9), frame))
    return out


def send(
    targets: tuple[tuple[str, int], tuple[str, int] | None],
    timeline: Timeline,
    *,
    intervals: int | None = None,
) -> None:
    """Send in real time; the targets are resolved again every interval."""
    start = time.monotonic()
    timeline.unix0 = int(time.time())
    k = 0
    while intervals is None or k < intervals:
        emissions = timeline.interval_emissions(k)
        addresses = []
        for target in targets:
            try:
                info = socket.getaddrinfo(*target, type=socket.SOCK_DGRAM)[0] if target else None
            except OSError:
                info = None  # not resolvable yet: this interval is not sent there
            addresses.append(info)
        with contextlib.ExitStack() as stack:
            sockets: dict[int, socket.socket] = {}
            for e in emissions:
                delay = start + e.offset - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                info = addresses[e.port]
                if info is None:
                    continue
                family, _, _, _, address = info
                if family not in sockets:
                    sockets[family] = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM))
                with contextlib.suppress(OSError):
                    sockets[family].sendto(e.payload, address)
        k += 1


def _int_env(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_send = sub.add_parser("send")
    target = os.environ.get("NETFLOW_GEN_TARGET")
    second = os.environ.get("NETFLOW_GEN_SECOND_TARGET") or None
    p_send.add_argument("--target", type=_target, required=target is None, default=target)
    p_send.add_argument("--second-target", type=_target, default=second)
    p_send.add_argument("--interval", type=int, default=_int_env("NETFLOW_GEN_INTERVAL", INTERVAL))
    p_send.add_argument(
        "--spike-after", type=int, default=_int_env("NETFLOW_GEN_SPIKE_AFTER", SPIKE_AFTER)
    )
    p_send.add_argument("--sampling", type=int, default=_int_env("NETFLOW_GEN_SAMPLING", 0))
    p_send.add_argument("--drop-every", type=int, default=_int_env("NETFLOW_GEN_DROP_EVERY", 0))
    p_pcap = sub.add_parser("pcap")
    p_pcap.add_argument("out", type=Path)
    p_pcap.add_argument("--intervals", type=int, default=1)
    p_pcap.add_argument("--sampling", type=int, default=0)
    p_pcap.add_argument("--drop-every", type=int, default=0)
    args = parser.parse_args(argv)
    if args.command == "send":
        if isinstance(args.target, str):
            args.target = _target(args.target)
        if isinstance(args.second_target, str):
            args.second_target = _target(args.second_target)
        timeline = Timeline(
            interval=args.interval,
            spike_after=args.spike_after,
            sampling=args.sampling,
            drop_every=args.drop_every,
            probe=args.second_target is not None,
        )
        send((args.target, args.second_target), timeline)
        return 0
    import generate

    with args.out.open("wb") as fh:
        records = lab_capture(args.intervals, sampling=args.sampling, drop_every=args.drop_every)
        generate.write_pcap(fh, records)
    return 0


if __name__ == "__main__":
    sys.exit(main())

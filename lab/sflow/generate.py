# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Synthetic sFlow v5 for the lab and the tests (add-sflow-analysis D11).

Standard library only and deterministic: the same interval always gives the
same datagrams, so the tests know every expected number exactly. Everything
here is invented: documentation addresses (192.0.2.0/24, 198.51.100.0/24,
2001:db8::/32), the lab agent 10.99.0.2 and locally administered MAC
addresses. No real capture is used.

The module also builds the other flow protocols' headers (D14) and writes
classic pcap files (D15, D16) for the tests of the census and replay tools.

Usage:
    python generate.py send --target HOST:PORT [--interval S] [--spike-after N]
                            [--drop-every N]
    python generate.py pcap OUT [--intervals N]
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import os
import socket
import struct
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

# --- Lab pattern (D11) -------------------------------------------------------

AGENT = "10.99.0.2"  # lab-sw-01
IF_IN = 524  # ge-0/0/23: every sampled frame enters here
IF_OUT = 525  # ge-0/0/24: and leaves here
IF_SPEED = 10**9
RATES = (256, 1024)  # alternating between consecutive samples (RF-25)
INTERVAL = 60  # seconds; SFLOW_GEN_INTERVAL
SPIKE_AFTER = 13  # regular intervals before one spike; SFLOW_GEN_SPIKE_AFTER
SPIKE_FACTOR = 10
COUNTER_PERIOD = 20  # seconds between counter samples
SAMPLES_PER_DATAGRAM = 6
HEADER_BYTES = 128  # bytes of each frame copied into a sample
FCS = 4  # frame_length includes the FCS; the copied header does not


@dataclass(frozen=True)
class Flow:
    """One synthetic conversation: per interval, ``samples`` flow samples."""

    label: str
    src: str
    dst: str
    proto: str  # tcp, udp, icmp
    sport: int
    dport: int
    frame_length: int  # as the agent reports it, FCS included
    samples: int

    @property
    def protocol_key(self) -> str:
        if self.proto == "icmp":
            return "icmp"
        return f"{self.proto}/{min(self.sport, self.dport)}"


FLOWS = (
    Flow("web", "192.0.2.10", "198.51.100.20", "tcp", 51000, 443, 1518, 24),
    Flow("dns", "192.0.2.11", "198.51.100.21", "udp", 53000, 53, 124, 12),
    Flow("ping", "192.0.2.12", "198.51.100.22", "icmp", 0, 0, 102, 6),
)
SPIKE_FLOW = "web"


# --- XDR and frames ----------------------------------------------------------


def u16(v: int) -> bytes:
    return struct.pack("!H", v)


def u32(v: int) -> bytes:
    return struct.pack("!I", v)


def u64(v: int) -> bytes:
    return struct.pack("!Q", v)


def opaque(data: bytes) -> bytes:
    return u32(len(data)) + data + b"\0" * (-len(data) % 4)


def xdr_address(addr: str) -> bytes:
    ip = ipaddress.ip_address(addr)
    return u32(1 if ip.version == 4 else 2) + ip.packed


def mac(group: int, n: int) -> bytes:
    """A locally administered MAC address 02:00:00:aa:fG:NN."""
    return bytes((0x02, 0x00, 0x00, 0xAA, 0xF0 | group, n))


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def ipv4(
    src: str,
    dst: str,
    proto: int,
    payload: bytes,
    *,
    ident: int = 1,
    more_fragments: bool = False,
    offset: int = 0,
    options: bytes = b"",
    total_length: int | None = None,
) -> bytes:
    ihl = 5 + len(options) // 4
    length = total_length if total_length is not None else ihl * 4 + len(payload)
    flags = (0x2000 if more_fragments else 0) | (offset // 8)
    head = struct.pack(
        "!BBHHHBBH4s4s",
        0x40 | ihl,
        0,
        length,
        ident,
        flags,
        64,
        proto,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    head += options
    head = head[:10] + u16(_checksum(head)) + head[12:]
    return head + payload


def ipv6(
    src: str,
    dst: str,
    next_header: int,
    payload: bytes,
    *,
    extensions: tuple[int, ...] = (),
    fragment: tuple[int, bool] | None = None,
) -> bytes:
    """IPv6 with optional extension headers (types 0, 43, 60: 8 bytes each).

    ``fragment`` adds a fragment header (offset, more fragments) last.
    """
    body = payload
    following = next_header
    if fragment:
        offset, more = fragment
        body = struct.pack("!BBHI", following, 0, offset | int(more), 7) + body
        following = 44
    for ext in reversed(list(extensions)):
        body = struct.pack("!BB6s", following, 0, b"\x01\x04\0\0\0\0") + body
        following = ext
    head = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(body),
        following,
        64,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return head + body


def tcp(sport: int, dport: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 0x18, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes = b"", length: int | None = None) -> bytes:
    return struct.pack("!HHHH", sport, dport, length or 8 + len(payload), 0) + payload


def icmp(kind: int, code: int, payload: bytes = b"") -> bytes:
    return struct.pack("!BBHI", kind, code, 0, 0x00010001) + payload


def ethernet(
    dst: bytes, src: bytes, ethertype: int, payload: bytes, vlans: tuple[int, ...] = ()
) -> bytes:
    tags = b""
    for i, vid in enumerate(vlans):
        tpid = 0x88A8 if i == 0 and len(vlans) > 1 else 0x8100
        tags += u16(tpid) + u16(vid)
    return dst + src + tags + u16(ethertype) + payload


def flow_frame(flow: Flow, vlans: tuple[int, ...] = ()) -> bytes:
    """The frame of a flow, ``frame_length - FCS`` bytes, padded with zeros."""
    size = flow.frame_length - FCS
    if flow.proto == "tcp":
        upper, number = tcp(flow.sport, flow.dport), 6
    elif flow.proto == "udp":
        upper, number = udp(flow.sport, flow.dport), 17
    else:
        upper, number = icmp(8, 0), 1
    ip_version = ipaddress.ip_address(flow.src).version
    overhead = 14 + 4 * len(vlans) + (20 if ip_version == 4 else 40)
    upper += b"\0" * max(0, size - overhead - len(upper))
    if ip_version == 4:
        packet, ethertype = ipv4(flow.src, flow.dst, number, upper), 0x0800
    else:
        packet, ethertype = ipv6(flow.src, flow.dst, 58 if number == 1 else number, upper), 0x86DD
    return ethernet(mac(1, 0x20), mac(0, 0x10), ethertype, packet, vlans)


# --- sFlow v5 ----------------------------------------------------------------


def sample(fmt: int, body: bytes, enterprise: int = 0) -> bytes:
    return u32(enterprise << 12 | fmt) + u32(len(body)) + body


def record(fmt: int, body: bytes, enterprise: int = 0) -> bytes:
    return sample(fmt, body, enterprise)


def raw_header(frame: bytes, frame_length: int, *, protocol: int = 1, stripped: int = FCS) -> bytes:
    body = u32(protocol) + u32(frame_length) + u32(stripped) + opaque(frame[:HEADER_BYTES])
    return record(1, body)


def interface(kind: str, value: int) -> int:
    """Compact interface encoding of a flow sample (format 1)."""
    if kind == "ifindex":
        return value
    if kind == "discarded":
        return 1 << 30 | value
    return 2 << 30 | value  # multiple


def flow_sample(
    *,
    seq: int,
    rate: int,
    pool: int,
    records: list[bytes],
    source: int = IF_IN,
    drops: int = 0,
    inp: tuple[str, int] = ("ifindex", IF_IN),
    out: tuple[str, int] = ("ifindex", IF_OUT),
    expanded: bool = False,
) -> bytes:
    if expanded:
        fmt_of = {"ifindex": 0, "discarded": 1, "multiple": 2}
        body = (
            u32(seq)
            + u32(0)
            + u32(source)
            + u32(rate)
            + u32(pool)
            + u32(drops)
            + u32(fmt_of[inp[0]])
            + u32(inp[1])
            + u32(fmt_of[out[0]])
            + u32(out[1])
        )
    else:
        body = (
            u32(seq)
            + u32(source)
            + u32(rate)
            + u32(pool)
            + u32(drops)
            + u32(interface(*inp))
            + u32(interface(*out))
        )
    body += u32(len(records)) + b"".join(records)
    return sample(3 if expanded else 1, body)


def generic_counters(
    if_index: int, in_octets: int, out_octets: int, in_pkts: int = 0, out_pkts: int = 0
) -> bytes:
    body = (
        u32(if_index)
        + u32(6)  # ethernetCsmacd
        + u64(IF_SPEED)
        + u32(1)  # full duplex
        + u32(3)  # admin up, oper up
        + u64(in_octets)
        + u32(in_pkts)
        + u32(0) * 5
        + u64(out_octets)
        + u32(out_pkts)
        + u32(0) * 4
        + u32(0)  # promiscuous: false
    )
    return record(1, body)


def counter_sample(
    *, seq: int, if_index: int, records: list[bytes], expanded: bool = False
) -> bytes:
    if expanded:
        body = u32(seq) + u32(0) + u32(if_index)
    else:
        body = u32(seq) + u32(if_index)
    body += u32(len(records)) + b"".join(records)
    return sample(4 if expanded else 2, body)


def datagram(
    samples: list[bytes], *, seq: int = 1, uptime_ms: int = 0, agent: str = AGENT, version: int = 5
) -> bytes:
    return (
        u32(version)
        + xdr_address(agent)
        + u32(0)
        + u32(seq)
        + u32(uptime_ms)
        + u32(len(samples))
        + b"".join(samples)
    )


# --- The deterministic lab timeline ------------------------------------------


@dataclass(frozen=True)
class Emission:
    offset: float  # seconds from the start of the timeline
    payload: bytes


@dataclass
class Expected:
    """What one interval of the pattern must aggregate to (D5, D11)."""

    samples: int = 0
    min_rate: int = 0
    max_rate: int = 0
    in_bytes: int = 0  # of IF_IN; IF_OUT's outbound is the same traffic
    frames: int = 0
    variance: int = 0  # Σ N(N-1)L² (D5)
    senders: dict[str, int] = field(default_factory=dict)
    receivers: dict[str, int] = field(default_factory=dict)
    protocols: dict[str, int] = field(default_factory=dict)


def is_spike(k: int, spike_after: int = SPIKE_AFTER) -> bool:
    return k % (spike_after + 1) == spike_after


def interval_samples(k: int, spike_after: int = SPIKE_AFTER) -> list[tuple[Flow, int]]:
    """The (flow, sampling rate) of every flow sample of interval k, in order."""
    counts = {
        f.label: f.samples
        * (SPIKE_FACTOR if f.label == SPIKE_FLOW and is_spike(k, spike_after) else 1)
        for f in FLOWS
    }
    order = []
    for i in range(max(counts.values())):
        order += [f for f in FLOWS if i < counts[f.label]]
    return [(flow, RATES[j % 2]) for j, flow in enumerate(order)]


def expected_interval(k: int, spike_after: int = SPIKE_AFTER) -> Expected:
    exp = Expected()
    sums: dict[str, defaultdict[str, int]] = {
        d: defaultdict(int) for d in ("senders", "receivers", "protocols")
    }
    rates = []
    for flow, rate in interval_samples(k, spike_after):
        size = flow.frame_length * rate
        exp.samples += 1
        exp.in_bytes += size
        exp.frames += rate
        exp.variance += rate * (rate - 1) * flow.frame_length**2
        sums["senders"][flow.src] += size
        sums["receivers"][flow.dst] += size
        sums["protocols"][flow.protocol_key] += size
        rates.append(rate)
    exp.min_rate, exp.max_rate = min(rates), max(rates)
    exp.senders = dict(sums["senders"])
    exp.receivers = dict(sums["receivers"])
    exp.protocols = dict(sums["protocols"])
    return exp


class Timeline:
    """Datagrams of consecutive intervals, with every sequence number running on.

    The counters of IF_IN (inbound) and IF_OUT (outbound) grow by exactly the
    traffic the flow samples stand for, so estimates and counters agree (D17).
    """

    def __init__(
        self,
        *,
        interval: int = INTERVAL,
        spike_after: int = SPIKE_AFTER,
        agent: str = AGENT,
        drop_every: int = 0,
    ) -> None:
        self.interval = interval
        self.spike_after = spike_after
        self.agent = agent
        self.drop_every = drop_every
        self.datagram_seq = 0
        self.flow_seq = 0
        self.counter_seq = 0
        self.pool = 0
        self.octets = 0
        self.frames = 0
        self.dropped = 0
        self.frame_cache: dict[str, bytes] = {f.label: flow_frame(f) for f in FLOWS}

    def _datagram(self, samples: list[bytes], offset: float) -> Emission | None:
        self.datagram_seq += 1
        payload = datagram(
            samples, seq=self.datagram_seq, uptime_ms=int(offset * 1000), agent=self.agent
        )
        if self.drop_every and self.datagram_seq % self.drop_every == 0:
            self.dropped += 1
            return None
        return Emission(offset, payload)

    def _counters(self, offset: float) -> Emission | None:
        samples = []
        for if_index, ins, outs in ((IF_IN, self.octets, 0), (IF_OUT, 0, self.octets)):
            self.counter_seq += 1
            pkts_in = self.frames if if_index == IF_IN else 0
            pkts_out = self.frames if if_index == IF_OUT else 0
            rec = generic_counters(if_index, ins, outs, pkts_in % 2**32, pkts_out % 2**32)
            samples.append(counter_sample(seq=self.counter_seq, if_index=if_index, records=[rec]))
        return self._datagram(samples, offset)

    def interval_emissions(self, k: int) -> list[Emission]:
        """Interval k's datagrams, in time order; call for k = 0, 1, 2… in turn."""
        start = k * self.interval
        flows = interval_samples(k, self.spike_after)
        chunks = [
            flows[i : i + SAMPLES_PER_DATAGRAM] for i in range(0, len(flows), SAMPLES_PER_DATAGRAM)
        ]
        step = self.interval / len(chunks)
        counter_times = [float(t) for t in range(0, self.interval, COUNTER_PERIOD)]
        out: list[Emission | None] = []
        for n, chunk in enumerate(chunks):
            at = (n + 0.5) * step
            while counter_times and counter_times[0] <= at:
                out.append(self._counters(start + counter_times.pop(0)))
            samples = []
            for flow, rate in chunk:
                self.flow_seq += 1
                self.pool += rate
                self.octets += flow.frame_length * rate
                self.frames += rate
                rec = raw_header(self.frame_cache[flow.label], flow.frame_length)
                samples.append(
                    flow_sample(seq=self.flow_seq, rate=rate, pool=self.pool, records=[rec])
                )
            out.append(self._datagram(samples, start + at))
        for t in counter_times:
            out.append(self._counters(start + t))
        return [e for e in out if e is not None]


# --- Other flow protocols (D14) ----------------------------------------------


def netflow_v5(count: int = 2, *, length: int | None = None) -> bytes:
    head = u16(5) + u16(count) + u32(1000) + u32(1_700_000_000) + u32(0) + u32(1) + bytes(4)
    body = bytes(48 * count)
    data = head + body
    return data if length is None else data[:length].ljust(length, b"\0")


def netflow_v9(flowset_id: int = 0) -> bytes:
    head = u16(9) + u16(1) + u32(1000) + u32(1_700_000_000) + u32(1) + u32(0)
    flowset = u16(flowset_id) + u16(12) + u16(256) + u16(1) + u16(8) + u16(4)
    return head + flowset


def ipfix(set_id: int = 2, *, length: int | None = None) -> bytes:
    body = u16(set_id) + u16(12) + u16(256) + u16(1) + u16(8) + u16(4)
    total = 16 + len(body)
    head = u16(10) + u16(length if length is not None else total) + u32(1_700_000_000)
    head += u32(1) + u32(0)
    return head + body


def sflow_other_version(version: int) -> bytes:
    """A short sFlow datagram of another version (2 or 4): header, no samples."""
    return u32(version) + xdr_address(AGENT) + u32(1) + u32(0) + u32(0)


# --- Classic pcap (D15, D16) -------------------------------------------------

LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229
LINKTYPE_LINUX_SLL = 113
LINKTYPE_LINUX_SLL2 = 276
LINKTYPES = (
    LINKTYPE_ETHERNET,
    LINKTYPE_RAW,
    LINKTYPE_IPV4,
    LINKTYPE_IPV6,
    LINKTYPE_LINUX_SLL,
    LINKTYPE_LINUX_SLL2,
)
CAPTURE_SRC = "192.0.2.50"  # the "agent host" of synthetic captures
CAPTURE_DST = "192.0.2.60"  # the "collector" of synthetic captures
CAPTURE_SRC6 = "2001:db8::50"
CAPTURE_DST6 = "2001:db8::60"


def udp_ip(
    payload: bytes, *, ipv6_transport: bool = False, sport: int = 50000, dport: int = 6343
) -> bytes:
    if ipv6_transport:
        return ipv6(CAPTURE_SRC6, CAPTURE_DST6, 17, udp(sport, dport, payload))
    return ipv4(CAPTURE_SRC, CAPTURE_DST, 17, udp(sport, dport, payload))


def link_frame(ip_packet: bytes, linktype: int) -> bytes:
    """Wrap an IP packet in the link-layer header of ``linktype``."""
    ethertype = 0x0800 if ip_packet[0] >> 4 == 4 else 0x86DD
    if linktype == LINKTYPE_ETHERNET:
        return ethernet(mac(2, 0x60), mac(2, 0x50), ethertype, ip_packet)
    if linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
        return ip_packet
    if linktype == LINKTYPE_LINUX_SLL:
        return u16(0) + u16(1) + u16(6) + mac(2, 0x50) + b"\0\0" + u16(ethertype) + ip_packet
    if linktype == LINKTYPE_LINUX_SLL2:
        return (
            u16(ethertype) + u16(0) + u32(2) + u16(1) + bytes((0, 6)) + mac(2, 0x50) + b"\0\0"
        ) + ip_packet
    raise ValueError(f"unsupported link type {linktype}")


def fragments(payload: bytes, *, ipv6_transport: bool = False) -> list[bytes]:
    """A UDP datagram split into two IP fragments."""
    whole = udp(50000, 6343, payload)
    cut = 16  # a multiple of 8
    if ipv6_transport:
        return [
            ipv6(CAPTURE_SRC6, CAPTURE_DST6, 17, whole[:cut], fragment=(0, True)),
            ipv6(CAPTURE_SRC6, CAPTURE_DST6, 17, whole[cut:], fragment=(cut, False)),
        ]
    return [
        ipv4(CAPTURE_SRC, CAPTURE_DST, 17, whole[:cut], ident=9, more_fragments=True),
        ipv4(CAPTURE_SRC, CAPTURE_DST, 17, whole[cut:], ident=9, offset=cut),
    ]


def write_pcap(
    out: BinaryIO,
    records: list[tuple[int, bytes]],
    *,
    linktype: int = LINKTYPE_ETHERNET,
    big_endian: bool = False,
    nanoseconds: bool = False,
    truncate_last: int = 0,
    snapped: dict[int, int] | None = None,
) -> None:
    """Write (timestamp in ns, frame) records as a classic pcap file.

    ``truncate_last`` cuts that many bytes off the end of the file;
    ``snapped`` maps a record index to a captured length shorter than the frame.
    """
    end = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nanoseconds else 0xA1B2C3D4
    data = struct.pack(end + "IHHiIII", magic, 2, 4, 0, 0, 262144, linktype)
    for i, (ts, frame) in enumerate(records):
        sec, frac = divmod(ts, 10**9)
        if not nanoseconds:
            frac //= 1000
        captured = frame[: (snapped or {}).get(i, len(frame))]
        data += struct.pack(end + "IIII", sec, frac, len(captured), len(frame)) + captured
    out.write(data[: len(data) - truncate_last] if truncate_last else data)


def pcapng_header() -> bytes:
    """The start of a pcapng file: a section header block."""
    body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    length = 12 + len(body)
    return struct.pack("<II", 0x0A0D0D0A, length) + body + struct.pack("<I", length)


def lab_capture(
    intervals: int = 1, *, linktype: int = LINKTYPE_ETHERNET, interval: int = INTERVAL
) -> list[tuple[int, bytes]]:
    """The lab timeline as pcap records, starting at an invented time."""
    timeline = Timeline(interval=interval)
    base = 1_700_000_000 * 10**9
    out = []
    for k in range(intervals):
        for e in timeline.interval_emissions(k):
            out.append((base + round(e.offset * 10**9), link_frame(udp_ip(e.payload), linktype)))
    return out


# --- Command line ------------------------------------------------------------


def _target(value: str) -> tuple[str, int]:
    """``host:port``; with a range of ports (``host:6343-6344``) the first one."""
    host, _, port = value.rpartition(":")
    return host.strip("[]"), int(port.split("-")[0])


def send(target: tuple[str, int], timeline: Timeline, *, intervals: int | None = None) -> None:
    """Send the timeline in real time; the target is resolved again every interval,
    so a receiver that starts late or restarts with another address is found."""
    start = time.monotonic()
    k = 0
    while intervals is None or k < intervals:
        emissions = timeline.interval_emissions(k)
        try:
            family, _, _, _, address = socket.getaddrinfo(*target, type=socket.SOCK_DGRAM)[0]
        except OSError:
            family, address = None, None  # not resolvable yet: this interval is not sent
        with contextlib.ExitStack() as stack:
            sock = stack.enter_context(socket.socket(family, socket.SOCK_DGRAM)) if family else None
            for e in emissions:
                delay = start + e.offset - time.monotonic()
                if delay > 0:
                    time.sleep(delay)
                if sock is None:
                    continue
                try:
                    sock.sendto(e.payload, address)
                except OSError:
                    pass  # the receiver may not be up yet; the next datagram retries
        k += 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p_send = sub.add_parser("send")
    target = os.environ.get("SFLOW_GEN_TARGET")
    p_send.add_argument("--target", type=_target, required=target is None, default=target)
    p_send.add_argument(
        "--interval", type=int, default=int(os.environ.get("SFLOW_GEN_INTERVAL", INTERVAL))
    )
    p_send.add_argument(
        "--spike-after", type=int, default=int(os.environ.get("SFLOW_GEN_SPIKE_AFTER", SPIKE_AFTER))
    )
    p_send.add_argument("--drop-every", type=int, default=0)
    p_pcap = sub.add_parser("pcap")
    p_pcap.add_argument("out", type=Path)
    p_pcap.add_argument("--intervals", type=int, default=1)
    args = parser.parse_args(argv)
    if args.command == "send":
        timeline = Timeline(
            interval=args.interval, spike_after=args.spike_after, drop_every=args.drop_every
        )
        send(args.target, timeline)
        return 0
    with args.out.open("wb") as fh:
        write_pcap(fh, lab_capture(args.intervals))
    return 0


if __name__ == "__main__":
    sys.exit(main())

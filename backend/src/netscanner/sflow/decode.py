# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""sFlow v5 decoder (design D4), as specified by sFlow.org, big-endian XDR.

Every read is checked against the bytes left, and every sample and record
must end on its declared boundary. Any violation makes the whole datagram
``malformed``, so nothing partial is aggregated. Unknown samples, records and
header protocols are skipped by their declared length and counted. The
decoder returns plain dataclasses or a ``DecodeError``; it raises nothing.

Parsed: flow samples (format 1) and expanded flow samples (3) with their
raw packet header record (Ethernet, up to two 802.1Q/802.1ad tags, IPv4 with
its IHL, IPv6 with up to 4 extension headers, TCP, UDP, ICMP and ICMPv6), and
counter samples (2) and expanded counter samples (4) with the generic
interface counters record.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import Counter
from dataclasses import dataclass
from typing import Final, Literal

type Address = ipaddress.IPv4Address | ipaddress.IPv6Address
type PortKind = Literal["ifindex", "unknown", "discarded", "multiple"]
type SkipReason = Literal["unknown_sample", "unknown_record", "unparsed_header"]

VERSION: Final = 5
SAMPLE_FLOW: Final = 1
SAMPLE_COUNTERS: Final = 2
SAMPLE_FLOW_EXPANDED: Final = 3
SAMPLE_COUNTERS_EXPANDED: Final = 4
RECORD_RAW_HEADER: Final = 1
RECORD_GENERIC_COUNTERS: Final = 1
GENERIC_COUNTERS_LENGTH: Final = 88
HEADER_ETHERNET: Final = 1
VLAN_TPIDS: Final = (0x8100, 0x88A8, 0x9100)
MAX_VLAN_TAGS: Final = 2
MAX_IPV6_EXTENSIONS: Final = 4
IPV6_EXTENSIONS: Final = (0, 43, 60, 51, 44)  # hop-by-hop, routing, options, AH, fragment
ICMP: Final = 1
TCP: Final = 6
UDP: Final = 17
ICMPV6: Final = 58


class _Malformed(Exception):
    """Internal: a bound or a boundary was violated."""

    def __init__(self, where: str) -> None:
        super().__init__(where)
        self.where = where


@dataclass(frozen=True, slots=True)
class DecodeError:
    reason: Literal["malformed"]
    where: str  # which check failed; never any content of the datagram


@dataclass(frozen=True, slots=True)
class Port:
    """An input or output interface of a flow sample."""

    kind: PortKind
    value: int  # ifIndex, discard reason or number of interfaces; 0 when unknown


@dataclass(frozen=True, slots=True)
class PacketInfo:
    """What the copied header of a sampled frame says (no MAC, no payload)."""

    ethertype: int
    vlans: tuple[int, ...] = ()
    src: Address | None = None
    dst: Address | None = None
    ip_protocol: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    icmp_type: int | None = None


@dataclass(frozen=True, slots=True)
class FlowSample:
    sequence: int
    source_type: int
    source_index: int
    sampling_rate: int
    sample_pool: int
    drops: int
    input: Port
    output: Port
    frame_length: int | None  # from the raw packet header record, if any
    packet: PacketInfo | None  # None when the header was not parsed


@dataclass(frozen=True, slots=True)
class InterfaceCounters:
    if_index: int
    if_type: int
    if_speed: int
    direction: int
    status: int
    in_octets: int
    in_ucast: int
    in_multicast: int
    in_broadcast: int
    in_discards: int
    in_errors: int
    in_unknown_protos: int
    out_octets: int
    out_ucast: int
    out_multicast: int
    out_broadcast: int
    out_discards: int
    out_errors: int
    promiscuous: int


@dataclass(frozen=True, slots=True)
class CounterSample:
    sequence: int
    source_type: int
    source_index: int
    counters: InterfaceCounters | None  # None without a generic counters record


@dataclass(frozen=True, slots=True)
class Datagram:
    agent: Address
    sub_agent_id: int
    sequence: int
    uptime_ms: int
    flow_samples: tuple[FlowSample, ...]
    counter_samples: tuple[CounterSample, ...]
    skipped: dict[str, int]  # SkipReason -> count


class _Reader:
    __slots__ = ("data", "end", "pos")

    def __init__(self, data: bytes | memoryview, pos: int = 0, end: int | None = None) -> None:
        self.data = data
        self.pos = pos
        self.end = len(data) if end is None else end

    @property
    def left(self) -> int:
        return self.end - self.pos

    def take(self, n: int, where: str) -> bytes:
        if n < 0 or n > self.left:
            raise _Malformed(where)
        start = self.pos
        self.pos += n
        return bytes(self.data[start : self.pos])

    def u32(self, where: str) -> int:
        return int.from_bytes(self.take(4, where), "big")

    def u64(self, where: str) -> int:
        return int.from_bytes(self.take(8, where), "big")

    def sub(self, n: int, where: str) -> _Reader:
        """A reader over the next n bytes; this one moves past them."""
        if n < 0 or n > self.left:
            raise _Malformed(where)
        sub = _Reader(self.data, self.pos, self.pos + n)
        self.pos += n
        return sub

    def count(self, where: str, minimum_size: int = 8) -> int:
        """A declared number of items that must fit in the bytes left."""
        n = self.u32(where)
        if n * minimum_size > self.left:
            raise _Malformed(where)
        return n

    def done(self, where: str) -> None:
        if self.pos != self.end:
            raise _Malformed(where)


def _address(r: _Reader, where: str) -> Address:
    kind = r.u32(where)
    if kind == 1:
        return ipaddress.IPv4Address(r.take(4, where))
    if kind == 2:
        return ipaddress.IPv6Address(r.take(16, where))
    raise _Malformed(where)


def peek_agent(data: bytes) -> Address | None:
    """The agent address of an sFlow v5 datagram, reading only its first bytes."""
    try:
        r = _Reader(data)
        if r.u32("version") != VERSION:
            return None
        return _address(r, "agent")
    except _Malformed:
        return None


def _port(kind_code: int, value: int) -> Port:
    if kind_code == 0:
        return Port("ifindex", value) if value else Port("unknown", 0)
    if kind_code == 1:
        return Port("discarded", value)
    if kind_code == 2:
        return Port("multiple", value)
    return Port("unknown", 0)


def _compact_port(word: int) -> Port:
    return _port(word >> 30, word & 0x3FFFFFFF)


# --- Copied packet header ----------------------------------------------------


def _transport(
    proto: int, data: bytes, pos: int, skipped: Counter[str]
) -> tuple[int | None, int | None, int | None]:
    """Ports or ICMP type; (None, None, None) and counted when not in the header."""
    if proto in (TCP, UDP):
        if len(data) - pos < 4:
            skipped["unparsed_header"] += 1
            return None, None, None
        sport, dport = struct.unpack_from("!HH", data, pos)
        return sport, dport, None
    if proto in (ICMP, ICMPV6):
        if len(data) - pos < 1:
            skipped["unparsed_header"] += 1
            return None, None, None
        return None, None, data[pos]
    skipped["unparsed_header"] += 1
    return None, None, None


def _ipv4(
    data: bytes, pos: int, ethertype: int, vlans: tuple[int, ...], skipped: Counter[str]
) -> PacketInfo:
    if len(data) - pos < 20 or data[pos] >> 4 != 4:
        raise _Malformed("ipv4_header")
    ihl = (data[pos] & 0x0F) * 4
    if ihl < 20 or len(data) - pos < ihl:
        raise _Malformed("ipv4_ihl")
    proto = data[pos + 9]
    offset = struct.unpack_from("!H", data, pos + 6)[0] & 0x1FFF
    src = ipaddress.IPv4Address(data[pos + 12 : pos + 16])
    dst = ipaddress.IPv4Address(data[pos + 16 : pos + 20])
    if offset:
        skipped["unparsed_header"] += 1  # a later fragment: no transport header
        return PacketInfo(ethertype, vlans, src, dst, proto)
    sport, dport, icmp_type = _transport(proto, data, pos + ihl, skipped)
    return PacketInfo(ethertype, vlans, src, dst, proto, sport, dport, icmp_type)


def _ipv6(
    data: bytes, pos: int, ethertype: int, vlans: tuple[int, ...], skipped: Counter[str]
) -> PacketInfo:
    if len(data) - pos < 40 or data[pos] >> 4 != 6:
        raise _Malformed("ipv6_header")
    nxt = data[pos + 6]
    src = ipaddress.IPv6Address(data[pos + 8 : pos + 24])
    dst = ipaddress.IPv6Address(data[pos + 24 : pos + 40])
    pos += 40
    for _ in range(MAX_IPV6_EXTENSIONS + 1):
        if nxt not in IPV6_EXTENSIONS:
            sport, dport, icmp_type = _transport(nxt, data, pos, skipped)
            return PacketInfo(ethertype, vlans, src, dst, nxt, sport, dport, icmp_type)
        if len(data) - pos < 8:
            break  # the copied header ends inside the extension headers
        following = data[pos]
        if nxt == 44:
            if struct.unpack_from("!H", data, pos + 2)[0] & 0xFFF8:
                skipped["unparsed_header"] += 1  # a later fragment
                return PacketInfo(ethertype, vlans, src, dst, following)
            size = 8
        elif nxt == 51:
            size = (data[pos + 1] + 2) * 4
        else:
            size = (data[pos + 1] + 1) * 8
        pos += size
        nxt = following
    skipped["unparsed_header"] += 1
    return PacketInfo(ethertype, vlans, src, dst)


def parse_ethernet(data: bytes, skipped: Counter[str]) -> PacketInfo | None:
    """The packet information of a copied Ethernet header (no MAC kept)."""
    if len(data) < 14:
        raise _Malformed("ethernet_header")
    pos = 12
    vlans: list[int] = []
    ethertype = struct.unpack_from("!H", data, pos)[0]
    while ethertype in VLAN_TPIDS:
        if len(vlans) == MAX_VLAN_TAGS:
            skipped["unparsed_header"] += 1
            return None
        if len(data) - pos < 6:
            raise _Malformed("vlan_tag")
        vlans.append(struct.unpack_from("!H", data, pos + 2)[0] & 0x0FFF)
        pos += 4
        ethertype = struct.unpack_from("!H", data, pos)[0]
    pos += 2
    tags = tuple(vlans)
    if ethertype == 0x0800:
        return _ipv4(data, pos, ethertype, tags, skipped)
    if ethertype == 0x86DD:
        return _ipv6(data, pos, ethertype, tags, skipped)
    skipped["unparsed_header"] += 1
    return PacketInfo(ethertype, tags)


# --- Samples -----------------------------------------------------------------


def _flow_sample(r: _Reader, expanded: bool, skipped: Counter[str]) -> FlowSample:
    sequence = r.u32("flow_sample")
    if expanded:
        source_type, source_index = r.u32("flow_sample"), r.u32("flow_sample")
    else:
        word = r.u32("flow_sample")
        source_type, source_index = word >> 24, word & 0xFFFFFF
    rate, pool, drops = r.u32("flow_sample"), r.u32("flow_sample"), r.u32("flow_sample")
    if rate == 0:
        raise _Malformed("sampling_rate")
    if expanded:
        inp = _port(r.u32("flow_sample"), r.u32("flow_sample"))
        out = _port(r.u32("flow_sample"), r.u32("flow_sample"))
    else:
        inp, out = _compact_port(r.u32("flow_sample")), _compact_port(r.u32("flow_sample"))
    frame_length: int | None = None
    packet: PacketInfo | None = None
    seen_header = False
    for _ in range(r.count("record_count")):
        fmt = r.u32("record_type")
        body = r.sub(r.u32("record_length"), "record_length")
        if fmt != RECORD_RAW_HEADER or seen_header:
            skipped["unknown_record"] += 1
            continue
        seen_header = True
        protocol = body.u32("raw_header")
        frame_length = body.u32("raw_header")
        body.u32("raw_header")  # stripped
        size = body.u32("raw_header")
        header = body.take(size, "raw_header_bytes")
        body.take(-size % 4, "raw_header_padding")
        body.done("raw_header_end")
        if protocol == HEADER_ETHERNET:
            packet = parse_ethernet(header, skipped)
        else:
            skipped["unparsed_header"] += 1
    r.done("flow_sample_end")
    return FlowSample(
        sequence, source_type, source_index, rate, pool, drops, inp, out, frame_length, packet
    )


_COUNTERS = struct.Struct("!IIQIIQIIIIIIQIIIIII")


def _counter_sample(r: _Reader, expanded: bool, skipped: Counter[str]) -> CounterSample:
    sequence = r.u32("counter_sample")
    if expanded:
        source_type, source_index = r.u32("counter_sample"), r.u32("counter_sample")
    else:
        word = r.u32("counter_sample")
        source_type, source_index = word >> 24, word & 0xFFFFFF
    counters: InterfaceCounters | None = None
    for _ in range(r.count("record_count")):
        fmt = r.u32("record_type")
        body = r.sub(r.u32("record_length"), "record_length")
        if fmt != RECORD_GENERIC_COUNTERS or counters is not None:
            skipped["unknown_record"] += 1
            continue
        if body.left != GENERIC_COUNTERS_LENGTH:
            raise _Malformed("generic_counters_length")
        counters = InterfaceCounters(
            *_COUNTERS.unpack(body.take(GENERIC_COUNTERS_LENGTH, "generic_counters"))
        )
    r.done("counter_sample_end")
    return CounterSample(sequence, source_type, source_index, counters)


def _decode(data: bytes) -> Datagram:
    r = _Reader(data)
    if r.u32("version") != VERSION:
        raise _Malformed("version")
    agent = _address(r, "agent")
    sub_agent, sequence, uptime = r.u32("header"), r.u32("header"), r.u32("header")
    skipped: Counter[str] = Counter()
    flows: list[FlowSample] = []
    counters: list[CounterSample] = []
    for _ in range(r.count("sample_count")):
        fmt = r.u32("sample_type")
        body = r.sub(r.u32("sample_length"), "sample_length")
        if fmt in (SAMPLE_FLOW, SAMPLE_FLOW_EXPANDED):
            flows.append(_flow_sample(body, fmt == SAMPLE_FLOW_EXPANDED, skipped))
        elif fmt in (SAMPLE_COUNTERS, SAMPLE_COUNTERS_EXPANDED):
            counters.append(_counter_sample(body, fmt == SAMPLE_COUNTERS_EXPANDED, skipped))
        else:
            skipped["unknown_sample"] += 1  # another enterprise or format
    r.done("datagram_end")
    return Datagram(
        agent, sub_agent, sequence, uptime, tuple(flows), tuple(counters), dict(skipped)
    )


def decode(data: bytes) -> Datagram | DecodeError:
    """The decoded datagram, or why it is malformed. Never raises."""
    try:
        return _decode(data)
    except _Malformed as exc:
        return DecodeError("malformed", exc.where)
    except (struct.error, ValueError, IndexError):  # pragma: no cover - guarded by the reads
        return DecodeError("malformed", "unexpected")

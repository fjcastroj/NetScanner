# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Classic pcap reader shared by flow_census.py and flow_replay.py.

add-sflow-analysis D15 and D16. Standard library only; imports nothing from
NetScanner and opens no socket. It yields, per record, only what the tools
need: a timestamp and the UDP payload of a complete datagram, or why the
record has none. The source address and the source and destination ports
are extracted only when the caller asks (``endpoints=True``,
add-netflow-sequence-census D2), as opaque values for in-memory keys; the
tools never print or store them. The replay does not ask for them.

Supported: both byte orders, microsecond and nanosecond timestamps, and the
link types Ethernet (1, with up to two VLAN tags), raw IP (101), raw IPv4
(228), raw IPv6 (229), Linux cooked v1 (113) and v2 (276).
"""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Literal

MAGIC_US = 0xA1B2C3D4
MAGIC_NS = 0xA1B23C4D
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
MAX_RECORD = 262144  # larger declared lengths mean a corrupt file

LINK_ETHERNET = 1
LINK_RAW = 101
LINK_IPV4 = 228
LINK_IPV6 = 229
LINK_SLL = 113
LINK_SLL2 = 276
LINK_TYPES = (LINK_ETHERNET, LINK_RAW, LINK_IPV4, LINK_IPV6, LINK_SLL, LINK_SLL2)
VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)
IPV6_EXTENSIONS = (0, 43, 60, 51)  # skipped; 44 (fragment) is a fragment

type Kind = Literal["udp", "non_udp", "fragment", "truncated"]


class UnsupportedFile(Exception):
    """Not a classic pcap of a supported link type. The message holds no content."""


@dataclass(frozen=True, slots=True)
class Record:
    timestamp_ns: int
    kind: Kind
    payload: bytes | None = None  # the UDP payload, for kind "udp" only
    # With endpoints=True and kind "udp" only: opaque in-memory key values.
    source: bytes | None = None  # packed source address, 4 or 16 bytes
    source_port: int | None = None
    destination_port: int | None = None


@dataclass(frozen=True, slots=True)
class Header:
    endian: str
    nanoseconds: bool
    link_type: int


def read_header(fh: BinaryIO) -> Header:
    head = fh.read(24)
    if head[:4] == PCAPNG_MAGIC:
        raise UnsupportedFile("pcapng is not supported; save the capture as classic pcap")
    if len(head) < 24:
        raise UnsupportedFile("not a pcap file")
    for endian in ("<", ">"):
        (magic,) = struct.unpack_from(endian + "I", head)
        if magic in (MAGIC_US, MAGIC_NS):
            (link_type,) = struct.unpack_from(endian + "I", head, 20)
            link_type &= 0xFFFF
            if link_type not in LINK_TYPES:
                raise UnsupportedFile("unsupported link type")
            return Header(endian, magic == MAGIC_NS, link_type)
    raise UnsupportedFile("not a pcap file")


def _ip_payload(frame: bytes, link_type: int) -> bytes | None:
    """The IP packet inside a frame, or None when it is not IP."""
    if link_type in (LINK_RAW, LINK_IPV4, LINK_IPV6):
        return frame
    # Where the protocol type is, and where the packet starts.
    type_at, data_at = {LINK_ETHERNET: (12, 14), LINK_SLL: (14, 16), LINK_SLL2: (0, 20)}[link_type]
    if len(frame) < data_at:
        return None
    (ethertype,) = struct.unpack_from("!H", frame, type_at)
    for _ in range(2):  # a VLAN tag: TCI and the inner type precede the packet
        if ethertype not in VLAN_TPIDS:
            break
        if len(frame) < data_at + 4:
            return None
        (ethertype,) = struct.unpack_from("!H", frame, data_at + 2)
        data_at += 4
    if ethertype not in (0x0800, 0x86DD):
        return None
    return frame[data_at:]


def classify_packet(ip: bytes | None) -> tuple[Kind, bytes | None]:
    """The UDP payload of a complete datagram, or why there is none."""
    kind, payload, _ = _udp_datagram(ip)
    return kind, payload


type Endpoints = tuple[bytes, int, int]  # source address, source port, destination port


def _udp_datagram(ip: bytes | None) -> tuple[Kind, bytes | None, Endpoints | None]:
    """``classify_packet`` with the endpoint values of a complete datagram."""
    if not ip:
        return "non_udp", None, None
    version = ip[0] >> 4
    if version == 4:
        if len(ip) < 20:
            return "truncated", None, None
        ihl = (ip[0] & 0x0F) * 4
        (total,) = struct.unpack_from("!H", ip, 2)
        (flags,) = struct.unpack_from("!H", ip, 6)
        if flags & 0x3FFF:  # more fragments, or an offset
            return "fragment", None, None
        if ip[9] != 17:
            return "non_udp", None, None
        if ihl < 20 or total > len(ip) or total < ihl + 8:
            return "truncated", None, None
        udp = ip[ihl:total]
        source = bytes(ip[12:16])
    elif version == 6:
        if len(ip) < 40:
            return "truncated", None, None
        (length,) = struct.unpack_from("!H", ip, 4)
        if 40 + length > len(ip):
            return "truncated", None, None
        nxt, pos, end = ip[6], 40, 40 + length
        for _ in range(8):
            if nxt == 44:
                return "fragment", None, None
            if nxt not in IPV6_EXTENSIONS:
                break
            if end - pos < 8:
                return "truncated", None, None
            size = (ip[pos + 1] + 2) * 4 if nxt == 51 else (ip[pos + 1] + 1) * 8
            nxt, pos = ip[pos], pos + size
        if nxt != 17:
            return "non_udp", None, None
        udp = ip[pos:end]
        source = bytes(ip[8:24])
    else:
        return "non_udp", None, None
    if len(udp) < 8:
        return "truncated", None, None
    (udp_length,) = struct.unpack_from("!H", udp, 4)
    if udp_length < 8 or udp_length > len(udp):
        return "truncated", None, None
    source_port, destination_port = struct.unpack_from("!HH", udp)
    return "udp", bytes(udp[8:udp_length]), (source, source_port, destination_port)


def read_records(fh: BinaryIO, header: Header, *, endpoints: bool = False) -> Iterator[Record]:
    """Every record after the file header; a cut record ends the file.

    With ``endpoints``, a complete UDP datagram also carries its source address
    and ports; without it, they are never extracted.
    """
    fmt = header.endian + "IIII"
    scale = 1 if header.nanoseconds else 1000
    while True:
        head = fh.read(16)
        if not head:
            return
        if len(head) < 16:
            yield Record(0, "truncated")
            return
        sec, frac, captured, original = struct.unpack(fmt, head)
        timestamp = sec * 10**9 + frac * scale
        if captured > MAX_RECORD:
            yield Record(timestamp, "truncated")
            return
        frame = fh.read(captured)
        if len(frame) < captured:
            yield Record(timestamp, "truncated")
            return
        if captured < original:
            yield Record(timestamp, "truncated")  # cut by the snap length
            continue
        if not endpoints:
            kind, payload = classify_packet(_ip_payload(frame, header.link_type))
            yield Record(timestamp, kind, payload)
            continue
        kind, payload, ends = _udp_datagram(_ip_payload(frame, header.link_type))
        if ends is None:
            yield Record(timestamp, kind, payload)
        else:
            yield Record(timestamp, kind, payload, *ends)


def first_timestamp(path: Path) -> int:
    """The timestamp of the first record, for ordering files; raises UnsupportedFile."""
    with path.open("rb") as fh:
        header = read_header(fh)
        for record in read_records(fh, header):
            return record.timestamp_ns
    return 0


def iterate(path: Path, *, endpoints: bool = False) -> Iterator[Record]:
    """Every record of one file; raises UnsupportedFile before the first.

    ``endpoints``: also return the source address and ports of UDP datagrams.
    """
    with path.open("rb") as fh:
        header = read_header(fh)
        yield from read_records(fh, header, endpoints=endpoints)

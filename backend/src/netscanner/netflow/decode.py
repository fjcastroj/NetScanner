# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow v5 decoder (add-netflow-v5-input design D3). Standard library only.

A datagram is a 24-byte header and ``count`` records of 48 bytes. NetFlow v5
has no length per record, so a datagram whose length is not exactly
``24 + 48 × count``, or whose count is 0 or above 30, is malformed as a whole:
nothing of it can be trusted record by record. Of each record only the
addresses, interfaces, packets, octets, times, ports and IP protocol are
kept; the next hop, TCP flags, ToS, AS numbers and masks are never read into
the result. A record with no packets, or with fewer octets than the 20 bytes
of an IPv4 header per packet, is skipped and counted. Never raises.
"""

from __future__ import annotations

import ipaddress
import struct
from collections import Counter
from dataclasses import dataclass
from typing import Final, Literal

from netscanner.sflow.decode import DecodeError

VERSION: Final = 5
HEADER_BYTES: Final = 24
RECORD_BYTES: Final = 48
MAX_RECORDS: Final = 30
MIN_OCTETS_PER_PACKET: Final = 20  # an IPv4 header
_HEADER: Final = struct.Struct("!HHIIIIBBH")
# srcaddr dstaddr (nexthop skipped) input output dPkts dOctets first last srcport dstport
# (pad1, tcp_flags skipped) prot (tos, AS numbers, masks and pad2 skipped)
_RECORD: Final = struct.Struct("!4s4s4xHHIIIIHH2xB9x")

type SkipReason = Literal["zero_packets", "short_octets"]


@dataclass(frozen=True, slots=True)
class Header:
    count: int
    sys_uptime: int  # milliseconds
    unix_secs: int
    unix_nsecs: int
    flow_sequence: int
    engine_type: int
    engine_id: int
    sampling_mode: int  # upper 2 bits of sampling_interval
    sampling_interval: int  # lower 14 bits


@dataclass(frozen=True, slots=True)
class Record:
    src: ipaddress.IPv4Address
    dst: ipaddress.IPv4Address
    input: int
    output: int
    packets: int
    octets: int
    first: int  # sys_uptime milliseconds at the first packet
    last: int  # sys_uptime milliseconds at the last packet
    src_port: int
    dst_port: int
    protocol: int


@dataclass(frozen=True, slots=True)
class Datagram:
    header: Header
    records: tuple[Record, ...]
    skipped: Counter[str]


def _header(data: bytes) -> Header:
    (
        _version,
        count,
        uptime,
        secs,
        nsecs,
        sequence,
        engine_type,
        engine_id,
        sampling,
    ) = _HEADER.unpack_from(data)
    return Header(
        count,
        uptime,
        secs,
        nsecs,
        sequence,
        engine_type,
        engine_id,
        sampling >> 14,
        sampling & 0x3FFF,
    )


def decode(data: bytes) -> Datagram | DecodeError:
    """The decoded datagram, or why it is malformed. Never raises."""
    if len(data) < HEADER_BYTES:
        return DecodeError("malformed", "header")
    (version, count) = struct.unpack_from("!HH", data)
    if version != VERSION:
        return DecodeError("malformed", "version")
    if not 1 <= count <= MAX_RECORDS:
        return DecodeError("malformed", "count")
    if len(data) != HEADER_BYTES + RECORD_BYTES * count:
        return DecodeError("malformed", "length")
    header = _header(data)
    records = []
    skipped: Counter[str] = Counter()
    for n in range(count):
        (src, dst, inp, out, packets, octets, first, last, sport, dport, protocol) = (
            _RECORD.unpack_from(data, HEADER_BYTES + RECORD_BYTES * n)
        )
        if packets == 0:
            skipped["zero_packets"] += 1
            continue
        if octets < MIN_OCTETS_PER_PACKET * packets:
            skipped["short_octets"] += 1
            continue
        records.append(
            Record(
                ipaddress.IPv4Address(src),
                ipaddress.IPv4Address(dst),
                inp,
                out,
                packets,
                octets,
                first,
                last,
                sport,
                dport,
                protocol,
            )
        )
    return Datagram(header, tuple(records), skipped)

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The common flow record (add-netflow-v5-input design D2). Pure code.

A record is what one sFlow flow sample or one NetFlow record says, with the
device already attributed by the caller:

- ``sampled``: ``packets`` packets of ``bytes`` bytes in total were sampled
  at 1 in ``rate``; an sFlow sample is one frame (``packets`` 1).
- ``counted``: the device counted ``bytes`` and ``packets`` itself.

``input`` and ``output`` are the ``ifIndex`` values that may be attributed to
an interface, or None. ``ethertype`` is None when nothing of the packet is
known; then no protocol, sender or receiver key is derived.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address
from typing import Final, Literal

type Address = IPv4Address | IPv6Address
type Basis = Literal["sampled", "counted"]

BASES: Final = ("sampled", "counted")  # the order of the parts of an interval record
TCP, UDP, ICMP, ICMPV6 = 6, 17, 1, 58


@dataclass(frozen=True, slots=True)
class FlowRecord:
    bytes: int
    packets: int
    basis: Basis
    rate: int | None = None  # sampled: the sampling rate of this record
    input: int | None = None
    output: int | None = None
    ethertype: int | None = None
    src: Address | None = None
    dst: Address | None = None
    ip_protocol: int | None = None
    src_port: int | None = None
    dst_port: int | None = None
    drops: int = 0  # samples the agent reports as dropped (sFlow)

    def __post_init__(self) -> None:
        if self.basis == "sampled" and (self.rate is None or self.rate < 1):
            raise ValueError("a sampled record needs a rate of at least 1")
        if self.basis not in BASES:
            raise ValueError(f"unknown basis {self.basis!r}")
        if self.packets < 1 or self.bytes < 0:
            raise ValueError("a record holds at least one packet and no negative bytes")


def protocol_key(record: FlowRecord) -> str | None:
    """``tcp/<lower port>``, ``udp/…``, ``icmp``, ``icmpv6``, ``ip/<n>`` or ``ethertype/<hex>``.

    The lower of the two ports approximates the service port; the ports of an
    ICMP record (where NetFlow v5 carries type and code) are ignored.
    """
    if record.ethertype is None:
        return None
    if record.ip_protocol is None:
        return None if record.src is not None else f"ethertype/{record.ethertype:04x}"
    if (
        record.ip_protocol in (TCP, UDP)
        and record.src_port is not None
        and record.dst_port is not None
    ):
        name = "tcp" if record.ip_protocol == TCP else "udp"
        return f"{name}/{min(record.src_port, record.dst_port)}"
    if record.ip_protocol == ICMP:
        return "icmp"
    if record.ip_protocol == ICMPV6:
        return "icmpv6"
    return f"ip/{record.ip_protocol}"

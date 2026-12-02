# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Which device a NetFlow v5 datagram belongs to (add-netflow-v5-input design D5).

NetFlow v5 names no exporter, and Docker Desktop rewrites the source address
of datagrams on published ports. In order:

1. ``NETSCANNER_NETFLOW_EXPORTERS`` assigns a listen port to an address; the
   device holding that address in the inventory, resolved like an sFlow agent
   address (special addresses never, ambiguity within a run, latest run, scope
   by management address), is the exporter (``netflow-port-assignment``).
2. Only on a port without assignment, and only when enabled, the UDP source
   address: when it is held by exactly one in-scope device, is not a default
   gateway of the container and is not an untrusted source
   (``netflow-source-address``).
3. Otherwise ``unknown_exporter``; a device outside the scope, ``out_of_scope``.

Both methods are inferred, with evidence: the listen port, the address and
the inventory address row it matched. Pure code: the rows, the scope and the
routing table text come from the caller.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Literal

from netscanner.sflow.acceptance import AMBIGUOUS, AgentMap, canonical, is_special
from netscanner.sflow.decode import Address
from netscanner.store.traffic import AddressRow

type State = Literal["resolved", "unknown", "ambiguous", "out_of_scope"]
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network
PORT_METHOD = "netflow-port-assignment"
SOURCE_METHOD = "netflow-source-address"


@dataclass(frozen=True)
class Assignment:
    """Ports ``first`` to ``last`` assigned to the device holding ``address``."""

    first: int
    last: int
    address: Address

    def ports(self) -> range:
        return range(self.first, self.last + 1)


@dataclass(frozen=True)
class Attributed:
    device_id: int
    address: Address  # the exporter address of the reception
    method: str
    evidence: dict[str, Any]


@dataclass(frozen=True)
class Unattributed:
    reason: Literal["unknown_exporter", "out_of_scope"]


@dataclass(frozen=True)
class AssignmentStatus:
    """What the receiver status shows of one assigned port."""

    port: int
    state: State
    device_id: int | None


def default_gateways(route_text: str) -> frozenset[Address]:
    """The default gateways of a Linux ``/proc/net/route`` table (IPv4)."""
    found = set()
    for line in route_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 3 or fields[1] != "00000000":
            continue
        try:
            raw = bytes.fromhex(fields[2])
        except ValueError:
            continue
        if len(raw) == 4 and raw != bytes(4):
            found.add(ipaddress.IPv4Address(raw[::-1]))
    return frozenset(found)


def _matched_rows(rows: Iterable[AddressRow]) -> dict[tuple[Address, int], tuple[str, int]]:
    """(address, device) → (source, run) of the most recent row."""
    out: dict[tuple[Address, int], tuple[str, int]] = {}
    for row in rows:
        key = (canonical(row.address), row.device_id)
        known = out.get(key)
        if known is None or row.run_id > known[1]:
            out[key] = (row.source, row.run_id)
    return out


class ExporterMap:
    """Port assignments and source attribution, resolved against the inventory."""

    def __init__(
        self,
        assignments: Iterable[Assignment],
        agents: AgentMap,
        rows: Iterable[AddressRow],
        *,
        source_attribution: bool = False,
        gateways: Iterable[Address] = (),
        untrusted: Iterable[Network] = (),
    ) -> None:
        self.agents = agents
        self.rows = _matched_rows(rows)
        self.source_attribution = source_attribution
        self.gateways = frozenset(canonical(g) for g in gateways)
        self.untrusted = tuple(untrusted)
        self.by_port: dict[int, Address] = {}
        for a in assignments:
            for port in a.ports():
                self.by_port[port] = canonical(a.address)

    def _resolve(self, address: Address) -> tuple[State, int | None]:
        if is_special(address):
            return "unknown", None
        owner = self.agents.owners.get(address)
        if owner is None:
            return "unknown", None
        if owner == AMBIGUOUS:
            return "ambiguous", None
        if owner not in self.agents.in_scope:
            return "out_of_scope", owner
        return "resolved", owner

    def assigned(self, port: int) -> int | None:
        """The in-scope device a port is assigned to, if it resolves."""
        address = self.by_port.get(port)
        if address is None:
            return None
        state, device = self._resolve(address)
        return device if state == "resolved" else None

    def status(self) -> list[AssignmentStatus]:
        out = []
        for port, address in sorted(self.by_port.items()):
            state, device = self._resolve(address)
            out.append(AssignmentStatus(port, state, device))
        return out

    def _evidence(self, port: int, address: Address, device: int) -> dict[str, Any]:
        source, run = self.rows[(address, device)]  # the owners come from these rows
        return {
            "listen_port": port,
            "address": str(address),
            "matched": {"device_id": device, "source": source, "run_id": run},
        }

    def _trusted_source(self, source: Address) -> bool:
        return source not in self.gateways and not any(source in n for n in self.untrusted)

    def attribute(self, port: int, source: Address | None) -> Attributed | Unattributed:
        assigned = self.by_port.get(port)
        if assigned is not None:
            state, device = self._resolve(assigned)
            if state == "out_of_scope":
                return Unattributed("out_of_scope")
            if state != "resolved" or device is None:
                return Unattributed("unknown_exporter")
            return Attributed(device, assigned, PORT_METHOD, self._evidence(port, assigned, device))
        if not self.source_attribution or source is None:
            return Unattributed("unknown_exporter")
        source = canonical(source)
        if not self._trusted_source(source):
            return Unattributed("unknown_exporter")
        state, device = self._resolve(source)
        if state == "out_of_scope":
            return Unattributed("out_of_scope")
        if state != "resolved" or device is None:
            return Unattributed("unknown_exporter")
        return Attributed(device, source, SOURCE_METHOD, self._evidence(port, source, device))


EMPTY = ExporterMap((), AgentMap({}, frozenset()), ())

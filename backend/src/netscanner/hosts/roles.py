# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Port role of a port where hosts are seen (add-host-location D6, D16).

:func:`port_role` is a pure function: the signals are read beforehand, in the
inventory's read transaction, and indexed by interface. The port is the one
reached through ``ifStackTable`` (the forwarding entry's ``port_interface_id``),
never the logical unit. The role is inferred, method ``host-port-role``.

Signals (any one makes the port ``infrastructure``):

- ``neighbour_managed``: a present LLDP or CDP entry on the port matches a
  managed device;
- ``neighbour_capability``: a present LLDP or CDP entry advertises router,
  bridge, WLAN access point or repeater; bridge together with telephone (a
  phone with a PC port) does not count;
- ``reported_by_managed``: a managed device reports this device as its
  neighbour on a port that maps to this interface;
- ``managed_mac``: a present learned forwarding entry on the port holds a
  known MAC address of another managed device.

On a link aggregate (``ieee8023adLag``) the signals of the aggregate and of
each present member count; without any, the role is ``unknown`` with
``aggregate_members_unknown`` unless a complete ``ifStackTable`` walk
established the members.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from netscanner.hosts.evidence import bounded_evidence
from netscanner.store.evidence import RecordInput
from netscanner.store.registry import Origin

ROLE_METHOD = "host-port-role"
IF_TYPE_LAG = 161  # ieee8023adLag

Role = Literal["infrastructure", "access", "unknown"]
SignalName = Literal[
    "neighbour_managed", "neighbour_capability", "reported_by_managed", "managed_mac"
]
SIGNALS: tuple[SignalName, ...] = (
    "neighbour_managed",
    "neighbour_capability",
    "reported_by_managed",
    "managed_mac",
)
# Capability names of LLDP (LldpSystemCapabilitiesMap) and CDP (cdpCacheCapabilities).
BRIDGE_CAPABILITIES = frozenset({"bridge", "transparentBridge", "sourceRouteBridge", "switch"})
OTHER_NETWORK_CAPABILITIES = frozenset({"router", "wlanAccessPoint", "repeater"})
TELEPHONE = "telephone"


@dataclass(frozen=True)
class NeighbourFact:
    """A present neighbour entry reported by this device on one of its interfaces."""

    entry_id: int
    protocol: str
    interface_id: int
    managed_device_id: int | None = None  # the match, when linked to one device
    managed_device_name: str | None = None
    capabilities: tuple[str, ...] | None = None
    last_seen_at: datetime | None = None


@dataclass(frozen=True)
class ReportFact:
    """A present neighbour entry of another managed device naming this interface."""

    entry_id: int
    reporter_device_id: int
    reporter_name: str | None
    interface_id: int
    last_seen_at: datetime | None = None


@dataclass(frozen=True)
class MacFact:
    """A present learned forwarding entry on this port holding another managed device's MAC."""

    fdb_entry_id: int
    interface_id: int
    managed_device_id: int
    managed_device_name: str | None = None


@dataclass(frozen=True)
class Signals:
    """Every signal of one device, indexed by interface id."""

    neighbours: Mapping[int, Sequence[NeighbourFact]] = field(default_factory=dict)
    reports: Mapping[int, Sequence[ReportFact]] = field(default_factory=dict)
    macs: Mapping[int, Sequence[MacFact]] = field(default_factory=dict)


@dataclass(frozen=True)
class Member:
    interface_id: int | None  # None when the member's ifIndex is not an interface
    record_id: int  # the aggregate_members row
    name: str | None = None


@dataclass(frozen=True)
class Port:
    """The port after the stack translation; ``interface_id`` None when there is none."""

    interface_id: int | None
    name: str | None = None
    if_type: int | None = None
    # Present aggregate_members rows of this aggregate.
    members: tuple[Member, ...] = ()
    # The device's latest ifStackTable walk was complete (ok or empty, no rejected row).
    stack_complete: bool = False

    @property
    def aggregate(self) -> bool:
        return self.if_type == IF_TYPE_LAG


@dataclass(frozen=True)
class Signal:
    signal: SignalName
    interface_id: int  # the port, or the member where it was found
    member: str | None  # the member's name when found on a member
    table: str  # the record cited
    record_id: int
    detail: dict[str, Any]


@dataclass(frozen=True)
class PortRole:
    role: Role
    signals: tuple[Signal, ...] = ()
    reason: str | None = None
    members: tuple[Member, ...] = ()
    method: str = ROLE_METHOD
    origin: str = str(Origin.INFERRED)

    def evidence(self, anchor: tuple[str, int], snapshot: dict[str, Any]) -> dict[str, Any]:
        """Validated evidence: the port record with a snapshot, then the signals, then the members.

        ``anchor`` is the record of the port (an interface, or the forwarding
        entry when the port has no interface). Every signal counted for the
        role; when not all fit, the first signal of each kind is listed first,
        so each kind found always appears, and the rest follow in a fixed
        order. ``omitted`` counts what was left out per group.
        """
        first = {
            **snapshot,
            "role": self.role,
            "signals": sorted({s.signal for s in self.signals}),
            "reason": self.reason,
            "signal_count": len(self.signals),
        }
        ordered = sorted(
            self.signals,
            key=lambda s: (SIGNALS.index(s.signal), s.member or "", s.record_id),
        )
        leaders = [next(s for s in ordered if s.signal == k) for k in SIGNALS
                   if any(s.signal == k for s in ordered)]  # fmt: skip
        rest = [s for s in ordered if s not in leaders]

        def inputs(signals: list[Signal]) -> list[RecordInput]:
            return [
                RecordInput(
                    table=s.table,
                    id=s.record_id,
                    snapshot={"signal": s.signal, "member": s.member, **s.detail},
                )
                for s in signals
            ]

        groups = [
            ("port", [RecordInput(table=anchor[0], id=anchor[1], snapshot=first)]),
            ("decisive_signals", inputs(leaders)),
            *((f"signals_{k}", inputs([s for s in rest if s.signal == k])) for k in SIGNALS),
            (
                "members",
                [RecordInput(table="aggregate_members", id=m.record_id)
                 for m in sorted(self.members, key=lambda m: m.record_id)],
            ),
        ]  # fmt: skip
        return bounded_evidence(ROLE_METHOD, groups)


def network_capabilities(names: Sequence[str] | None) -> list[str]:
    """The capabilities that make a neighbour a network device (D6).

    Bridge together with telephone is a phone with a PC port: the bridge does
    not count, while router, WLAN access point or repeater still do.
    """
    found = set(names or ())
    counted = set(OTHER_NETWORK_CAPABILITIES)
    if TELEPHONE not in found:
        counted |= BRIDGE_CAPABILITIES
    return sorted(found & counted)


def _signals_on(interface_id: int, member: str | None, signals: Signals) -> list[Signal]:
    found: list[Signal] = []
    for n in signals.neighbours.get(interface_id, ()):
        base = {"protocol": n.protocol}
        if n.managed_device_id is not None:
            found.append(
                Signal(
                    "neighbour_managed",
                    interface_id,
                    member,
                    "neighbor_entries",
                    n.entry_id,
                    {**base, "device_id": n.managed_device_id, "device": n.managed_device_name},
                )
            )
        capabilities = network_capabilities(n.capabilities)
        if capabilities:
            found.append(
                Signal(
                    "neighbour_capability",
                    interface_id,
                    member,
                    "neighbor_entries",
                    n.entry_id,
                    {**base, "capabilities": capabilities},
                )
            )
    for r in signals.reports.get(interface_id, ()):
        found.append(
            Signal(
                "reported_by_managed",
                interface_id,
                member,
                "neighbor_entries",
                r.entry_id,
                {"device_id": r.reporter_device_id, "device": r.reporter_name},
            )
        )
    for m in signals.macs.get(interface_id, ()):
        found.append(
            Signal(
                "managed_mac",
                interface_id,
                member,
                "fdb_entries",
                m.fdb_entry_id,
                {"device_id": m.managed_device_id, "device": m.managed_device_name},
            )
        )
    return found


def port_role(port: Port, signals: Signals) -> PortRole:
    """The role of one port of one device, from that device's signals."""
    if port.interface_id is None:
        return PortRole("unknown", reason="no_interface")
    found = _signals_on(port.interface_id, None, signals)
    if not port.aggregate:
        return PortRole("infrastructure" if found else "access", tuple(found))
    for m in port.members:
        if m.interface_id is None:
            continue
        found += _signals_on(m.interface_id, m.name or str(m.interface_id), signals)
    if found:
        return PortRole("infrastructure", tuple(found), members=port.members)
    if not port.stack_complete or not port.members:
        return PortRole("unknown", reason="aggregate_members_unknown", members=port.members)
    return PortRole("access", members=port.members)

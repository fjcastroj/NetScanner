# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Location of one host from its sightings (add-host-location D7, D17).

:func:`locate` is a pure function. Its sightings are already split into
confirmed and unconfirmed by the inventory (D17), and each carries the role
of its port (D6). Only confirmed sightings classify; an unconfirmed sighting
on an ``access`` or ``unknown`` port stops a location from being ``direct``.

Ports are compared after the ``ifStackTable`` translation, so two logical
units of one physical port, or one port in two VLANs, are one port.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from netscanner.hosts.evidence import bounded_evidence
from netscanner.hosts.roles import PortRole
from netscanner.store.evidence import RecordInput
from netscanner.store.registry import Origin

DIRECT_METHOD = "host-location-access-port"
CANDIDATES_METHOD = "host-location-candidates"

Kind = Literal["direct", "probable", "not_located"]
Reason = Literal[
    "single_access_port",
    "multiple_access_ports",
    "only_infrastructure_ports",
    "port_unknown",
    "unconfirmed_alternative",
    "no_confirmed_sighting",
    "no_current_sighting",
]
PortKey = tuple[int, str, int]  # device, "interface" or "bridge_port", id


@dataclass(frozen=True)
class Sighting:
    """A present learned forwarding entry of the host, with its attempt and port role."""

    entry_id: int
    device_id: int
    device_name: str | None
    bridge_port: int
    bridge_interface_name: str | None
    port_interface_id: int | None
    port_name: str | None
    vlan_id: int | None
    stack_failure: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    role: PortRole
    confirmed: bool
    # The device's latest attempt: its status is the reason of an unconfirmed sighting.
    attempt_status: str
    attempt_detail: str | None = None
    # The run of the complete attempt that confirmed the entry.
    confirmed_run_id: int | None = None

    @property
    def port_key(self) -> PortKey:
        if self.port_interface_id is not None:
            return (self.device_id, "interface", self.port_interface_id)
        return (self.device_id, "bridge_port", self.bridge_port)


@dataclass(frozen=True)
class Candidate:
    device_id: int
    device_name: str | None
    port_interface_id: int | None
    port_name: str | None
    bridge_port: int
    role: str
    vlans: tuple[int, ...]
    last_seen_at: datetime
    entry_ids: tuple[int, ...]
    unconfirmed: bool = False
    reason: str | None = None  # the attempt status of an unconfirmed candidate


@dataclass(frozen=True)
class Location:
    kind: Kind
    reason: Reason
    method: str | None
    candidates: tuple[Candidate, ...]
    # Unconfirmed alternatives listed apart (access or unknown ports, D17).
    unconfirmed_candidates: tuple[Candidate, ...]
    unconfirmed: tuple[Sighting, ...]
    flags: tuple[str, ...]
    unconfirmed_devices: tuple[int, ...]
    age: timedelta | None
    evidence: dict[str, Any] | None
    origin: str = str(Origin.INFERRED)


def candidate_key(c: Candidate) -> PortKey:
    if c.port_interface_id is not None:
        return (c.device_id, "interface", c.port_interface_id)
    return (c.device_id, "bridge_port", c.bridge_port)


def ports(sightings: list[Sighting], unconfirmed: bool = False) -> list[Candidate]:
    """The candidate ports of ``sightings``, one per port, in a fixed order."""
    grouped: dict[PortKey, list[Sighting]] = {}
    for s in sightings:
        grouped.setdefault(s.port_key, []).append(s)
    out = []
    for group in grouped.values():
        first = group[0]
        out.append(
            Candidate(
                device_id=first.device_id,
                device_name=first.device_name,
                port_interface_id=first.port_interface_id,
                port_name=first.port_name,
                bridge_port=first.bridge_port,
                role=first.role.role,
                vlans=tuple(sorted({s.vlan_id for s in group if s.vlan_id is not None})),
                last_seen_at=max(s.last_seen_at for s in group),
                entry_ids=tuple(sorted(s.entry_id for s in group)),
                unconfirmed=unconfirmed,
                reason=first.attempt_status if unconfirmed else None,
            )
        )
    return sorted(out, key=lambda c: (c.device_id, c.port_name or "", c.bridge_port))


def _classify(
    confirmed: list[Candidate], alternatives: list[Candidate]
) -> tuple[Kind, Reason, list[Candidate]]:
    access = [c for c in confirmed if c.role == "access"]
    unknown = [c for c in confirmed if c.role == "unknown"]
    infrastructure = [c for c in confirmed if c.role == "infrastructure"]
    if len(access) == 1 and not unknown:
        if alternatives:
            return "probable", "unconfirmed_alternative", access
        return "direct", "single_access_port", access
    if len(access) >= 2:
        return "probable", "multiple_access_ports", access + unknown
    if unknown:
        return "probable", "port_unknown", access + unknown
    return "probable", "only_infrastructure_ports", infrastructure


def locate(
    sightings: list[Sighting],
    *,
    unconfirmed_devices: tuple[int, ...] = (),
    now: datetime,
    stale_after: timedelta,
) -> Location:
    """The location of one host (D7).

    ``unconfirmed_devices`` are the devices with at least one complete attempt
    whose latest attempt is not complete: a coverage warning for every host,
    whether or not they had seen it.
    """
    confirmed = [s for s in sightings if s.confirmed]
    unconfirmed = [s for s in sightings if not s.confirmed]
    alternatives = ports([s for s in unconfirmed if s.role.role in ("access", "unknown")], True)
    flags: list[str] = []
    if unconfirmed_devices:
        flags.append("unconfirmed_devices")
    if not confirmed:
        reason: Reason = "no_confirmed_sighting" if unconfirmed else "no_current_sighting"
        return Location(
            "not_located",
            reason,
            None,
            (),
            tuple(alternatives),
            tuple(unconfirmed),
            tuple(flags),
            unconfirmed_devices,
            None,
            None,
        )
    kind, reason, candidates = _classify(ports(confirmed), alternatives)
    if len({s.confirmed_run_id for s in confirmed}) > 1:
        flags.append("mixed_runs")
    if any(s.stack_failure is not None for s in confirmed):
        flags.append("stack_unverified")
    age = now - max(s.last_seen_at for s in confirmed)
    if age > stale_after:
        flags.append("stale")
    method = DIRECT_METHOD if kind == "direct" else CANDIDATES_METHOD
    return Location(
        kind,
        reason,
        method,
        tuple(candidates),
        tuple(alternatives),
        tuple(unconfirmed),
        tuple(flags),
        unconfirmed_devices,
        age,
        location_evidence(method, kind, reason, confirmed + unconfirmed),
    )


def sighting_snapshot(s: Sighting) -> dict[str, Any]:
    return {
        "device_id": s.device_id,
        "device": s.device_name,
        "bridge_interface": s.bridge_interface_name,
        "port": s.port_name,
        "vlan_id": s.vlan_id,
        "bridge_port": s.bridge_port,
        "stack_failure": s.stack_failure,
        "last_seen_at": s.last_seen_at.isoformat(),
        "role": s.role.role,
        "role_signals": sorted({x.signal for x in s.role.signals}),
        "role_reason": s.role.reason,
        "signal_members": sorted({x.member for x in s.role.signals if x.member}),
        "confirmed": s.confirmed,
        "attempt": s.attempt_status,
    }


def _order(s: Sighting) -> tuple[Any, ...]:
    return (s.device_id, s.port_name or "", s.bridge_port, s.vlan_id or 0, s.entry_id)


def location_evidence(
    method: str,
    kind: str,
    reason: str,
    sightings: list[Sighting],
    excluded: dict[str, int] | None = None,
) -> dict[str, Any]:
    """One input per sighting, in a fixed order that puts what decides first.

    Confirmed sightings on ``access`` or ``unknown`` ports, then unconfirmed
    alternatives (``access`` or ``unknown``), then confirmed infrastructure
    sightings (the path), then the other unconfirmed ones; each group in a
    deterministic order. Classification used them all; ``omitted`` counts
    what did not fit per group, and ``excluded`` what was left out before
    listing, per reason.
    """
    deciding = ("access", "unknown")

    def group(confirmed: bool, roles: bool) -> list[RecordInput]:
        chosen = [s for s in sightings
                  if s.confirmed is confirmed and (s.role.role in deciding) is roles]  # fmt: skip
        return [
            RecordInput(table="fdb_entries", id=s.entry_id, snapshot=sighting_snapshot(s))
            for s in sorted(chosen, key=_order)
        ]

    groups = [
        ("decisive", group(True, True)),
        ("alternatives", group(False, True)),
        ("path", group(True, False)),
        ("unconfirmed_path", group(False, False)),
    ]
    return bounded_evidence(method, groups, {"kind": kind, "reason": reason}, excluded)

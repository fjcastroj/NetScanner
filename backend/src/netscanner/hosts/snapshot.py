# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Host locations for evaluation snapshots (add-host-location D9, D13).

``Store.finish_run`` calls :func:`snapshot_locations` through the snapshot's
own connection, so the locations are computed with the same read as the rest
of the document.

A snapshot holds only end-host data observed by its run, so that it can be
dated by the run's start and purged within the retention (D9):

- only hosts with a sighting observed by the run (last seen at or after the
  run's start) are included;
- their kind, reason and flags are those of the live view, computed with every
  sighting, earlier runs' included;
- only the sightings observed by the run are listed, in the document and in
  its evidence, and the candidates hold only those; the others are counted per
  reason: ``previous_run`` (last seen before the run started) or
  ``retention_expired`` (last seen before the retention limit), beside
  ``evidence_limit`` for what did not fit in the evidence.

IP-MAC associations are not part of a location; they stay in the devices'
``ip_mac``, filtered the same way.
"""

from __future__ import annotations

import dataclasses
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.hosts.inventory import Host, read_hosts
from netscanner.hosts.location import (
    Candidate,
    Sighting,
    candidate_key,
    location_evidence,
    ports,
)

OMITTED_REASONS = ("previous_run", "retention_expired")


def _candidate(c: Candidate) -> dict[str, Any]:
    return {**dataclasses.asdict(c), "vlans": list(c.vlans), "entry_ids": list(c.entry_ids)}


def _sighting(s: Sighting) -> dict[str, Any]:
    return {
        "entry_id": s.entry_id,
        "device_id": s.device_id,
        "device": s.device_name,
        "bridge_port": s.bridge_port,
        "bridge_interface": s.bridge_interface_name,
        "port_interface_id": s.port_interface_id,
        "port": s.port_name,
        "vlan_id": s.vlan_id,
        "stack_failure": s.stack_failure,
        "first_seen_at": s.first_seen_at,
        "last_seen_at": s.last_seen_at,
        "role": s.role.role,
        "role_reason": s.role.reason,
        "role_signals": sorted({x.signal for x in s.role.signals}),
        "confirmed": s.confirmed,
        "attempt_status": s.attempt_status,
        "attempt_detail": s.attempt_detail,
        "confirmed_run_id": s.confirmed_run_id,
    }


def omission(s: Sighting, *, since: datetime, limit: datetime) -> str | None:
    """Why a sighting is not listed in a snapshot, or None when it is."""
    if s.last_seen_at < limit:
        return "retention_expired"
    if s.last_seen_at < since:
        return "previous_run"
    return None


def _listed_candidates(
    candidates: tuple[Candidate, ...], listed: list[Sighting]
) -> list[dict[str, Any]]:
    """The live candidates restricted to the listed sightings; empty ones dropped."""
    out = []
    for c in candidates:
        at_port = [s for s in listed if s.port_key == candidate_key(c)]
        if at_port:
            [rebuilt] = ports(at_port, c.unconfirmed)
            out.append(_candidate(rebuilt))
    return out


def location_document(host: Host, *, since: datetime, limit: datetime) -> dict[str, Any] | None:
    """The host's location in a snapshot of a run started at ``since``.

    None when no sighting of the host was observed by the run within the
    retention (``limit``): the host is then left out of the snapshot.
    """
    listed: list[Sighting] = []
    omitted = dict.fromkeys(OMITTED_REASONS, 0)
    for s in host.sightings:
        reason = omission(s, since=since, limit=limit)
        if reason is None:
            listed.append(s)
        else:
            omitted[reason] += 1
    if not listed:
        return None
    location = host.location
    evidence = None
    if location.method is not None:
        evidence = location_evidence(
            location.method, location.kind, location.reason, listed, omitted
        )
    return {
        "mac": host.mac,
        "kind": location.kind,
        "reason": location.reason,
        "method": location.method,
        "origin": location.origin,
        "flags": list(location.flags),
        "unconfirmed_devices": list(location.unconfirmed_devices),
        "candidates": _listed_candidates(location.candidates, listed),
        "unconfirmed_candidates": _listed_candidates(location.unconfirmed_candidates, listed),
        "sightings": [_sighting(s) for s in listed],
        "omitted_sightings": omitted,
        "evidence": evidence,
    }


async def snapshot_locations(
    conn: AsyncConnection, now: datetime, since: datetime, limit: datetime
) -> list[dict[str, Any]]:
    """Locations of the hosts observed by the run started at ``since``; staleness left out."""
    found = await read_hosts(conn, now, timedelta.max)
    documents = (location_document(h, since=since, limit=limit) for h in found)
    return [d for d in documents if d is not None]

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""End-host routes (RF-14, RF-15, RF-22; add-host-location D10, D11).

Searches and details are ``POST`` requests with the address in the body, so
no access log records it. A 422 answer names the field and an error code,
never the value, nor the name of an unexpected field, which could itself be
an address. The location kind, origin and method are fields of their own.
Everything is read from stored data, without any SNMP query.

Each search and each device view logs its duration at INFO with the number of
hosts and ports it processed, not only those of the page, and the page size,
never an address: the measure of hypothesis HL5 on the real network.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import asdict
from typing import Any

from fastapi import APIRouter, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from netscanner.api.common import (
    DEFAULT_PAGE,
    MAX_PAGE,
    Svc,
    message_response,
    problems_response,
)
from netscanner.api.routes.inventory import table_body
from netscanner.hosts import Host, hosts
from netscanner.hosts.device_view import DeviceHosts, DevicePort, device_hosts
from netscanner.hosts.inventory import HistoryEntry, HostAddress, HostVlan, Source
from netscanner.hosts.location import Candidate, Location, Sighting
from netscanner.hosts.query import parse_mac, parse_query
from netscanner.hosts.roles import PortRole

router = APIRouter()
log = logging.getLogger("netscanner.api")

SEARCH_FIELDS = frozenset({"query", "limit", "offset"})
DETAIL_FIELDS = frozenset({"mac"})


# --- Request bodies -------------------------------------------------------------------


class BodyError(Exception):
    def __init__(self, problems: list[tuple[str, str]]) -> None:
        super().__init__("invalid body")
        self.problems = problems


async def _body(request: Request, fields: frozenset[str]) -> dict[str, Any]:
    """The JSON object of the request; problems name fields and codes only."""
    try:
        body = json.loads(await request.body() or b"{}")
    except ValueError:
        raise BodyError([("request", "invalid_json")]) from None
    if not isinstance(body, dict):
        raise BodyError([("request", "invalid_body")])
    if set(body) - fields:
        raise BodyError([("request", "unknown_field")])
    return body


def _integer(body: dict[str, Any], name: str, default: int, low: int, high: int | None) -> int:
    value = body.get(name, default)
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or value < low
        or (high is not None and value > high)
    ):
        raise BodyError([(name, f"invalid_{name}")])
    return value


# --- Bodies of the answers ----------------------------------------------------------------


def _source(s: Source) -> dict[str, Any]:
    return {
        "table": s.table,
        "record_id": s.record_id,
        "device_id": s.device_id,
        "device": s.device_name,
        "mib_object": s.mib_object,
        "query_id": s.query_id,
        "first_seen_at": s.first_seen_at,
        "last_seen_at": s.last_seen_at,
        "present": s.present,
        "stale": s.stale,
        "origin": s.origin,
        "method": s.method,
    }


def _address(a: HostAddress) -> dict[str, Any]:
    return {
        "address": a.address,
        "current": a.source.present,
        "stale": a.source.stale,
        "origin": a.source.origin,
        "source": _source(a.source),
    }


def _vlan(v: HostVlan) -> dict[str, Any]:
    return {"vlan_id": v.vlan_id, "origin": v.source.origin, "source": _source(v.source)}


def _candidate(c: Candidate) -> dict[str, Any]:
    return {**asdict(c), "vlans": list(c.vlans), "entry_ids": list(c.entry_ids)}


def _location(loc: Location, *, detail: bool) -> dict[str, Any]:
    body: dict[str, Any] = {
        "kind": loc.kind,
        "origin": loc.origin,
        "method": loc.method,
        "reason": loc.reason,
        "flags": list(loc.flags),
        "candidates": [_candidate(c) for c in loc.candidates],
    }
    if detail:
        body |= {
            "unconfirmed_candidates": [_candidate(c) for c in loc.unconfirmed_candidates],
            "unconfirmed_devices": list(loc.unconfirmed_devices),
            "age_seconds": None if loc.age is None else int(loc.age.total_seconds()),
            "evidence": loc.evidence,
        }
    return body


def _role(role: PortRole) -> dict[str, Any]:
    return {
        "role": role.role,
        "reason": role.reason,
        "origin": role.origin,
        "method": role.method,
        "signals": [asdict(s) for s in role.signals],
        "members": [asdict(m) for m in role.members],
    }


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
        "origin": "observed",
        "confirmed": s.confirmed,
        "confirmed_run_id": s.confirmed_run_id,
        "attempt_status": s.attempt_status,
        "attempt_detail": s.attempt_detail,
        "role": _role(s.role),
    }


def _history(h: HistoryEntry) -> dict[str, Any]:
    return asdict(h)


def _stale(host: Host) -> bool:
    """The host's newest observation is stale: its location, or else its addresses."""
    if host.sightings:
        return "stale" in host.location.flags
    return all(a.source.stale for a in host.addresses)


def _item(host: Host) -> dict[str, Any]:
    return {
        "mac": host.mac,
        "addresses": [_address(a) for a in host.addresses],
        "vlans": [_vlan(v) for v in host.vlans],
        "location": _location(host.location, detail=False),
        "first_seen_at": host.first_seen_at,
        "last_seen_at": host.last_seen_at,
        "stale": _stale(host),
    }


def _detail(host: Host) -> dict[str, Any]:
    return {
        **_item(host),
        "location": _location(host.location, detail=True),
        "sightings": [_sighting(s) for s in host.sightings if s.confirmed],
        "unconfirmed_sightings": [_sighting(s) for s in host.sightings if not s.confirmed],
        "ip_mac": [_address(a) for a in host.addresses],
        "history": [_history(h) for h in host.history],
    }


def _port(p: DevicePort) -> dict[str, Any]:
    return {
        "interface_id": p.interface_id,
        "name": p.name,
        "bridge_ports": list(p.bridge_ports),
        "role": p.role.role,
        "role_reason": p.role.reason,
        "origin": p.role.origin,
        "method": p.role.method,
        "evidence": p.evidence,
        "entry_count": p.entry_count,
        "host_count": len(p.hosts),
        "hosts": [asdict(h) for h in p.hosts],
    }


def _device_hosts(view: DeviceHosts) -> dict[str, Any]:
    return {
        "device_id": view.device_id,
        "attempt": None if view.attempt is None else asdict(view.attempt),
        "tables": {name: table_body(state) for name, state in view.tables.items()},
        "ports": [_port(p) for p in view.ports],
    }


# --- Routes --------------------------------------------------------------------------------


@router.post("/hosts/search", response_model=None)
async def search_hosts(request: Request, svc: Svc) -> dict[str, Any] | JSONResponse:
    """One exact IP or MAC address, or every host; most recently seen first."""
    try:
        body = await _body(request, SEARCH_FIELDS)
        limit = _integer(body, "limit", DEFAULT_PAGE, 1, MAX_PAGE)
        offset = _integer(body, "offset", 0, 0, None)
        text = body.get("query")
        query = None
        if text is not None:
            query = parse_query(text) if isinstance(text, str) else None
            if query is None:
                raise BodyError([("query", "invalid_query")])
    except BodyError as exc:
        return problems_response(exc.problems)
    started = time.perf_counter()
    if query is None:
        found = await hosts(svc.store)
    elif query.kind == "mac":
        found = await hosts(svc.store, macs=[query.value])
    else:
        found = await hosts(svc.store, ip_address=query.value)
    found.sort(key=lambda h: (h.last_seen_at, h.mac), reverse=True)
    page = found[offset : offset + limit]
    body = jsonable_encoder(
        {"total": len(found), "limit": limit, "offset": offset, "items": [_item(h) for h in page]}
    )
    log.info(
        "host search: by %s, %d hosts processed, %d returned (limit %d, offset %d), %.3f s",
        "all" if query is None else query.kind,
        len(found),
        len(page),
        limit,
        offset,
        time.perf_counter() - started,
    )
    return body


@router.post("/hosts/detail", response_model=None)
async def host_detail(request: Request, svc: Svc) -> dict[str, Any] | JSONResponse:
    try:
        body = await _body(request, DETAIL_FIELDS)
        text = body.get("mac")
        if text is None:
            raise BodyError([("mac", "required")])
        mac = parse_mac(text.strip()) if isinstance(text, str) else None
        if mac is None:
            raise BodyError([("mac", "invalid_mac")])
    except BodyError as exc:
        return problems_response(exc.problems)
    found = await hosts(svc.store, macs=[mac])
    if not found:
        return message_response("host not found", 404)
    return jsonable_encoder(_detail(found[0]))


@router.get("/devices/{device_id}/hosts", response_model=None)
async def get_device_hosts(device_id: int, svc: Svc) -> dict[str, Any] | JSONResponse:
    """Hosts per port of a device, from stored data only (no SNMP query)."""
    if not await svc.store.device_exists(device_id):
        return message_response("device not found", 404)
    started = time.perf_counter()
    view = await device_hosts(svc.store, device_id)
    body = jsonable_encoder(_device_hosts(view))
    log.info(
        "device hosts: device %d, %d ports, %d hosts processed, %d listed on ports, %.3f s",
        device_id,
        len(view.ports),
        view.host_total,
        sum(len(p.hosts) for p in view.ports),
        time.perf_counter() - started,
    )
    return body

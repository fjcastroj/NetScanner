# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Traffic routes (add-sflow-analysis D10, add-netflow-v5-input D11, inventory-api delta).

Read-only, behind the session like every ``/api`` route. A range needs both
bounds with a time zone and is never longer than the sFlow retention. The
routes read stored data only: no SNMP query, nothing sent to the network.
Every value states its source; ``/top`` reads one source at a time (sFlow by
default), because values of different sources are never added together.
NetFlow intervals are provisional until the active timeout has passed.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Query
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from netscanner.api.common import Svc, problems_response
from netscanner.netflow.attribution import Assignment, ExporterMap
from netscanner.sflow.acceptance import build_agent_map
from netscanner.store import configuration, traffic
from netscanner.traffic import reading
from netscanner.traffic.deviations import Parameters, deviations

router = APIRouter(prefix="/traffic")
From = Annotated[str, Query(alias="from", max_length=64)]
To = Annotated[str, Query(alias="to", max_length=64)]
DeviceId = Annotated[int | None, Query(gt=0, le=2**63 - 1)]


def _provisional(svc: Svc) -> reading.Provisional:
    return reading.Provisional(svc.store.clock(), svc.settings.netflow_active_timeout)


def _date(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("time zone is required")
    return parsed.astimezone(UTC)


def _range(svc: Svc, from_value: str, to_value: str) -> tuple[datetime, datetime] | JSONResponse:
    bounds = []
    for name, value in (("from", from_value), ("to", to_value)):
        try:
            bounds.append(_date(value))
        except (ValueError, OverflowError):
            return problems_response([(name, "expected an ISO 8601 date-time with a time zone")])
    since, until = bounds
    if until < since:
        return problems_response([("to", "must be at or after from")])
    if until - since > svc.settings.sflow_retention:
        return problems_response([("from", "range exceeds the sFlow retention")])
    return since, until


@router.get("/interfaces", response_model=None)
async def get_interfaces(
    svc: Svc, from_value: From, to_value: To, device_id: DeviceId = None
) -> dict[str, Any] | JSONResponse:
    bounds = _range(svc, from_value, to_value)
    if isinstance(bounds, JSONResponse):
        return bounds
    async with svc.store.engine.connect() as conn:
        result = await reading.interface_usage(
            conn, *bounds, device_id, provisional=_provisional(svc)
        )
    return jsonable_encoder(result)


@router.get("/top", response_model=None)
async def get_top(
    svc: Svc,
    from_value: From,
    to_value: To,
    dimension: Literal["sender", "receiver", "protocol"],
    device_id: DeviceId = None,
    limit: Annotated[int | None, Query(ge=1, le=100)] = None,
    source: Literal["sflow", "netflow"] = "sflow",
) -> dict[str, Any] | JSONResponse:
    bounds = _range(svc, from_value, to_value)
    if isinstance(bounds, JSONResponse):
        return bounds
    async with svc.store.engine.connect() as conn:
        result = await reading.top(
            conn, *bounds, dimension, limit or svc.settings.sflow_top_n, device_id, source
        )
    return jsonable_encoder(result)


@router.get("/deviations", response_model=None)
async def get_deviations(
    svc: Svc, from_value: From, to_value: To, device_id: DeviceId = None
) -> dict[str, Any] | JSONResponse:
    bounds = _range(svc, from_value, to_value)
    if isinstance(bounds, JSONResponse):
        return bounds
    s = svc.settings
    params = Parameters(
        s.sflow_deviation_factor,
        s.sflow_baseline_intervals,
        s.sflow_min_baseline,
        s.sflow_min_samples,
    )
    async with svc.store.engine.connect() as conn:
        result = await deviations(
            conn, *bounds, params, s.sflow_interval, device_id, provisional=_provisional(svc)
        )
    return jsonable_encoder(result)


@router.get("/status", response_model=None)
async def get_status(svc: Svc, from_value: From, to_value: To) -> dict[str, Any] | JSONResponse:
    bounds = _range(svc, from_value, to_value)
    if isinstance(bounds, JSONResponse):
        return bounds
    async with svc.store.engine.connect() as conn:
        assignments = await _assignments(svc, conn)
        result = await reading.status(conn, *bounds, assignments=assignments)
    return jsonable_encoder(result)


async def _assignments(svc: Svc, conn: Any) -> list[dict[str, Any]]:
    """The NetFlow port assignments and how they resolve now (add-netflow-v5-input D5)."""
    listed = svc.settings.netflow_exporter_list
    if not listed:
        return []
    rows = await traffic.agent_address_rows(conn)
    scope = await configuration.read_discovery_settings(conn)
    agents = build_agent_map(rows, scope["allowed_ranges"], scope["exclusions"])
    exporters = ExporterMap(
        [Assignment(ports.start, ports.stop - 1, address) for ports, address in listed],
        agents,
        rows,
    )
    addresses = {port: str(address) for ports, address in listed for port in ports}
    return [
        {"port": a.port, "address": addresses[a.port], "state": a.state, "device_id": a.device_id}
        for a in exporters.status()
    ]

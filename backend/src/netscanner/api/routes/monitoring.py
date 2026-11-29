# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interface monitoring and its signed rate-series cursors (design D10)."""

from __future__ import annotations

import base64
import hmac
import json
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Path, Query
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, StrictBool

from netscanner.api.common import Svc, message_response, problems_response
from netscanner.polling.series import monitoring_view, series_page
from netscanner.store.monitoring import QUERY_GAP, SAMPLE, SeriesPosition

router = APIRouter()
InterfaceId = Annotated[int, Path(gt=0, le=2**63 - 1)]
CursorScope = tuple[int, str, str]


class MonitoringSelection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    monitored: StrictBool


@router.put("/interfaces/{interface_id}/monitoring", response_model=None)
async def put_monitoring(
    interface_id: InterfaceId, payload: MonitoringSelection, svc: Svc
) -> dict[str, Any] | JSONResponse:
    result = await svc.store.set_monitoring(
        interface_id, payload.monitored, svc.settings.monitor_max_interfaces
    )
    if result == "not_found":
        return message_response("interface not found", 404)
    if result == "monitor_limit":
        return problems_response([("monitored", "monitor_limit")])
    return {"interface_id": interface_id, "monitored": payload.monitored}


@router.get("/monitoring")
async def get_monitoring(svc: Svc) -> dict[str, Any]:
    view = await monitoring_view(
        svc.store, svc.settings.monitor_interval, svc.settings.monitor_max_interfaces
    )
    return jsonable_encoder(view)


def _date(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("time zone is required")
    return parsed.astimezone(UTC)


def _signature(key: bytes, encoded: bytes) -> bytes:
    return base64.urlsafe_b64encode(hmac.digest(key, b"netscanner/rates/v1:" + encoded, "sha256"))


def _encode_cursor(key: bytes, scope: CursorScope, position: SeriesPosition) -> str:
    end, source, item_id = position
    body = json.dumps([*scope, end.isoformat(), source, item_id], separators=(",", ":"))
    encoded = base64.urlsafe_b64encode(body.encode("ascii"))
    return (encoded + b"." + _signature(key, encoded)).decode("ascii")


def _decode_cursor(key: bytes, scope: CursorScope, cursor: str) -> SeriesPosition:
    encoded, separator, signature = cursor.encode("ascii").partition(b".")
    if not separator or not hmac.compare_digest(signature, _signature(key, encoded)):
        raise ValueError("invalid cursor signature")
    data = json.loads(base64.urlsafe_b64decode(encoded))
    if not isinstance(data, list) or len(data) != 6 or tuple(data[:3]) != scope:
        raise ValueError("invalid cursor scope")
    end = _date(data[3])
    source, item_id = data[4:]
    if (
        not _date(scope[1]) <= end <= _date(scope[2])
        or type(source) is not int
        or source not in (SAMPLE, QUERY_GAP)
        or type(item_id) is not int
        or not 0 < item_id <= 2**63 - 1
    ):
        raise ValueError("invalid cursor position")
    return end, source, item_id


@router.get("/interfaces/{interface_id}/rates", response_model=None)
async def get_rates(
    interface_id: InterfaceId,
    svc: Svc,
    from_value: Annotated[str, Query(alias="from", max_length=64)],
    to_value: Annotated[str, Query(alias="to", max_length=64)],
    limit: Annotated[int, Query(ge=1, le=2000)] = 500,
    cursor: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
) -> dict[str, Any] | JSONResponse:
    bounds = []
    for name, value in (("from", from_value), ("to", to_value)):
        try:
            bounds.append(_date(value))
        except (ValueError, OverflowError):
            return problems_response([(name, "expected an ISO 8601 date-time with a time zone")])
    since, until = bounds
    if until < since:
        return problems_response([("to", "must be at or after from")])
    if until - since > svc.settings.monitor_retention:
        return problems_response([("from", "range exceeds monitoring retention")])

    scope = (interface_id, since.isoformat(), until.isoformat())
    key = svc.settings.secret_key.get_secret_value().encode("utf-8")
    after = None
    if cursor is not None:
        try:
            after = _decode_cursor(key, scope, cursor)
        except (ValueError, TypeError, OverflowError):
            return problems_response([("cursor", "invalid cursor")])
    result = await series_page(svc.store, interface_id, since, until, after, limit)
    if result is None:
        return message_response("interface not found", 404)
    items, position = result
    return jsonable_encoder(
        {
            "items": items,
            "next_cursor": _encode_cursor(key, scope, position) if position is not None else None,
        }
    )

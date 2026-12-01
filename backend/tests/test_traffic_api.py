# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Traffic routes (add-sflow-analysis task 4.4, inventory-api delta)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings

from .auth_helpers import api_client, create_admin, login
from .sflow_db import T0, make_device
from .sflow_lab import gen
from .sflow_stored import INTERVAL, store_lab_intervals

pytestmark = pytest.mark.db

ROUTES = ("interfaces", "top", "deviations", "status")


def window(start=T0, minutes: int = 30) -> dict[str, str]:
    return {"from": start.isoformat(), "to": (start + timedelta(minutes=minutes)).isoformat()}


@pytest.fixture
async def sw1(engine: AsyncEngine) -> int:
    async with engine.begin() as conn:
        return await make_device(
            conn, "lab-sw-01", "10.99.0.2", if_names={524: "ge-0/0/23", 525: "ge-0/0/24"}
        )


@pytest.fixture
async def client(engine: AsyncEngine, store_settings: Settings) -> AsyncIterator[TestClient]:
    await create_admin(engine)
    settings = store_settings.model_copy(update={"sflow_interval": INTERVAL})
    with api_client(settings) as test_client:
        login(test_client)
        yield test_client


async def test_every_route_on_the_pattern(
    engine: AsyncEngine, sw1: int, client: TestClient
) -> None:
    await store_lab_intervals(engine, sw1, gen.SPIKE_AFTER + 1, drops={("unknown_agent", ""): 1})
    usage = client.get("/api/traffic/interfaces", params=window())
    assert usage.status_code == 200, usage.text
    (device,) = usage.json()["devices"]
    inbound = next(i for i in device["interfaces"] if i["if_index"] == gen.IF_IN)
    assert (inbound["in"]["origin"], inbound["in"]["method"]) == (
        "inferred",
        "sflow-sample-scaling",
    )
    assert inbound["in"]["samples"] > 0 and inbound["in"]["min_rate"] == 256
    assert inbound["intervals"][1]["counter"]["in"]["origin"] == "observed"

    senders = client.get("/api/traffic/top", params={**window(), "dimension": "sender"})
    assert senders.status_code == 200, senders.text
    items = senders.json()["items"]
    assert items[0]["key"] == "192.0.2.10"
    assert [i["bytes"] for i in items] == sorted((i["bytes"] for i in items), reverse=True)
    limited = client.get(
        "/api/traffic/top", params={**window(), "dimension": "sender", "limit": 1, "device_id": sw1}
    ).json()
    assert len(limited["items"]) == 1 and limited["other"]["bytes"] > 0

    spike = T0 + timedelta(seconds=gen.SPIKE_AFTER * INTERVAL)
    found = client.get("/api/traffic/deviations", params=window(spike, 1))
    assert found.status_code == 200, found.text
    keys = {(d["dimension"], d["key"]) for d in found.json()["deviations"]}
    assert ("sender", "192.0.2.10") in keys
    first = next(d for d in found.json()["deviations"] if d["key"] == "192.0.2.10")
    assert first["evidence"]["factor"] == 3.0 and len(first["evidence"]["baseline_intervals"]) == 12

    state = client.get("/api/traffic/status", params=window()).json()
    timeline = gen.Timeline()
    sent = sum(len(timeline.interval_emissions(k)) for k in range(gen.SPIKE_AFTER + 1))
    assert state["accepted_total"] == sent
    assert state["drops_by_reason"] == {"unknown_agent": 14}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize(
    ("params", "field"),
    [
        ({"from": "2026-12-01T09:00:00", "to": "2026-12-01T10:00:00+00:00"}, "from"),
        ({"from": "2026-12-01T09:00:00+00:00", "to": "tomorrow"}, "to"),
        ({"from": "2026-11-01T09:00:00+00:00", "to": "2026-12-01T10:00:00+00:00"}, "from"),
        ({"from": "2026-12-01T10:00:00+00:00", "to": "2026-12-01T09:00:00+00:00"}, "to"),
    ],
)
def test_ranges_are_checked(
    client: TestClient, route: str, params: dict[str, str], field: str
) -> None:
    extra = {"dimension": "sender"} if route == "top" else {}
    response = client.get(f"/api/traffic/{route}", params={**params, **extra})
    assert response.status_code == 422
    assert [p["field"] for p in response.json()["detail"]] == [field]
    assert "tomorrow" not in response.text


def test_unknown_dimension(client: TestClient) -> None:
    response = client.get("/api/traffic/top", params={**window(), "dimension": "vlan"})
    assert response.status_code == 422


@pytest.mark.parametrize("route", ROUTES)
async def test_routes_need_a_session(
    engine: AsyncEngine, store_settings: Settings, route: str
) -> None:
    with api_client(store_settings) as anonymous:
        response = anonymous.get(f"/api/traffic/{route}", params=window())
    assert response.status_code == 401

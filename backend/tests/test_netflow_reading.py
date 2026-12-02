# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Reading, deviations and the API with NetFlow data (add-netflow-v5-input 6.1 to 6.3)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.sflow.service import SflowService
from netscanner.store.models import discovery_settings
from netscanner.traffic import deviations as dev
from netscanner.traffic.reading import Provisional, interface_usage, status, top

from .auth_helpers import api_client, create_admin, login
from .sflow_db import make_device
from .sflow_lab import nfgen
from .sflow_stored import store_lab_intervals
from .test_netflow_service import NO_ROUTES, SRX, T0, Wall, feed, netflow_settings

pytestmark = pytest.mark.db

PARAMS = dev.Parameters(factor=3.0, baseline_intervals=12, min_baseline=6, min_samples=30)
INTERVALS = nfgen.SPIKE_AFTER + 2
END = T0 + timedelta(seconds=60 * INTERVALS)
LATER = END + timedelta(hours=2)  # every interval final
SOON = END + timedelta(seconds=30)  # every interval still provisional


@pytest.fixture
async def stored(engine: AsyncEngine, store_settings: Settings) -> dict[str, int]:
    async with engine.begin() as conn:
        srx = await make_device(
            conn, "srx-01", SRX, if_names={nfgen.IF_IN: "ge-0/0/0", nfgen.IF_OUT: "ge-0/0/1"}
        )
        sw1 = await make_device(conn, "lab-sw-01", "10.99.0.2", if_names={524: "ge-0/0/23"})
        await conn.execute(update(discovery_settings).values(allowed_ranges=["10.99.0.0/24"]))
    wall = Wall(T0)
    service = SflowService(netflow_settings(store_settings), engine, wall=wall)
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    await feed(service, wall, nfgen.Timeline(drop_every=5), INTERVALS)
    return {"srx": srx, "sw1": sw1}


def final(now=LATER) -> Provisional:
    return Provisional(now, 1800)


async def test_interface_usage_of_netflow(engine: AsyncEngine, stored: dict[str, int]) -> None:
    async with engine.connect() as conn:
        usage = await interface_usage(conn, T0, END, provisional=final())
    (device,) = usage["devices"]
    assert (device["device_id"], device["source"], device["sys_name"]) == (
        stored["srx"],
        "netflow",
        "srx-01",
    )
    assert device["attribution"] == {"origin": "inferred", "methods": ["netflow-port-assignment"]}
    inbound = next(i for i in device["interfaces"] if i["if_index"] == nfgen.IF_IN)
    assert inbound["name"] == "ge-0/0/0" and inbound["in_inventory"]
    first = inbound["intervals"][0]["in"]
    expected = nfgen.expected_interval(0)
    assert first["bytes"] == expected.counted_bytes + expected.apportioned_bytes
    assert first["origin"] == "inferred" and first["source"] == "netflow"
    assert first["method"] == "netflow-uniform-apportioning"
    assert first["observed_share"] == pytest.approx(
        expected.counted_bytes / (expected.counted_bytes + expected.apportioned_bytes)
    )
    assert [p["basis"] for p in first["parts"]] == ["counted", "apportioned"]
    assert first["parts"][0]["origin"] == "observed"
    assert inbound["intervals"][0]["provisional"] is False
    assert inbound["intervals"][0]["counter"] is None


async def test_only_counted_parts_are_observed(engine: AsyncEngine, stored: dict[str, int]) -> None:
    async with engine.connect() as conn:
        usage = await interface_usage(conn, T0, END, provisional=final())
    assert usage["devices"]
    async with engine.connect() as conn:
        protocols = await top(conn, T0, END, "protocol", 20, source="netflow")
    by_key = {i["key"]: i for i in protocols["items"]}
    assert by_key["udp/53"]["origin"] == "observed"
    assert by_key["udp/53"]["method"] == "netflow-exporter-count"
    assert by_key["udp/53"]["observed_share"] == 1.0
    assert by_key["tcp/8080"]["origin"] == "inferred"


async def test_lost_flows_flag_the_values(engine: AsyncEngine, stored: dict[str, int]) -> None:
    async with engine.connect() as conn:
        usage = await interface_usage(conn, T0, END, provisional=final())
        state = await status(conn, T0, END)
    flagged = [
        iv["start"]
        for i in usage["devices"][0]["interfaces"]
        for iv in i["intervals"]
        if "flows_lost" in iv["in"]["flags"]
    ]
    assert flagged
    # Datagrams 5, 10 and 15 withheld, 30 flows each; the last one is not followed by any
    # other datagram, so its loss cannot be seen yet.
    assert state["lost_flows"] == 30 * 2


async def test_provisional_intervals(engine: AsyncEngine, stored: dict[str, int]) -> None:
    async with engine.connect() as conn:
        soon = await interface_usage(conn, T0, END, provisional=final(SOON))
        later = await interface_usage(conn, T0, END, provisional=final())
    intervals = soon["devices"][0]["interfaces"][0]["intervals"]
    assert all(iv["provisional"] for iv in intervals)
    assert not any(iv["provisional"] for iv in later["devices"][0]["interfaces"][0]["intervals"])


async def test_netflow_top_senders(engine: AsyncEngine, stored: dict[str, int]) -> None:
    async with engine.connect() as conn:
        senders = await top(conn, T0, END, "sender", 2, source="netflow")
        sflow = await top(conn, T0, END, "sender", 2)
    assert senders["source"] == "netflow"
    assert senders["items"][0]["key"] == "192.0.2.10"
    assert [i["bytes"] for i in senders["items"]] == sorted(
        (i["bytes"] for i in senders["items"]), reverse=True
    )
    assert senders["other"]["bytes"] > 0
    assert (
        senders["total_bytes"]
        == sum(i["bytes"] for i in senders["items"]) + senders["other"]["bytes"]
    )
    assert sflow["items"] == [] and sflow["source"] == "sflow"


async def test_netflow_spike_deviation(engine: AsyncEngine, stored: dict[str, int]) -> None:
    spike = T0 + timedelta(seconds=60 * nfgen.SPIKE_AFTER)
    window = (spike, spike + timedelta(minutes=1))
    async with engine.connect() as conn:
        found = await dev.deviations(conn, *window, PARAMS, 60, provisional=final())
        early = await dev.deviations(conn, *window, PARAMS, 60, provisional=final(SOON))
    keys = {(d["source"], d["dimension"], d["key"]) for d in found["deviations"]}
    assert ("netflow", "sender", "192.0.2.10") in keys
    spiking = next(d for d in found["deviations"] if d["key"] == "192.0.2.10")
    assert spiking["method"] == "netflow-mean-deviation"
    assert spiking["evidence"]["min_samples"] is None  # counted values: no sampling error
    assert not early["deviations"]
    reasons = {(i["key"], i["reason"]) for i in early["insufficient"]}
    assert ("192.0.2.10", "provisional") in reasons


async def test_status_of_netflow(engine: AsyncEngine, stored: dict[str, int]) -> None:
    assignments = [{"port": 2055, "address": SRX, "state": "resolved", "device_id": stored["srx"]}]
    async with engine.connect() as conn:
        state = await status(conn, T0, END, assignments=assignments)
    netflow = [a for a in state["accepted"] if a["source"] == "netflow"]
    assert {a["listen_port"] for a in netflow} == {2055}
    assert {a["attribution"]["method"] for a in netflow} == {"netflow-port-assignment"}
    assert all(a["clock_offset_ms"] is not None for a in netflow)
    assert state["assignments"][0]["sys_name"] == "srx-01"
    assert state["assignments"][0]["assignment_mismatch"] == 0


async def test_device_with_both_sources(engine: AsyncEngine, stored: dict[str, int]) -> None:
    await store_lab_intervals(engine, stored["srx"], 2)  # sFlow from the same device
    async with engine.connect() as conn:
        usage = await interface_usage(conn, T0, END, provisional=final())
    sources = sorted((d["device_id"], d["source"]) for d in usage["devices"])
    assert sources == [(stored["srx"], "netflow"), (stored["srx"], "sflow")]


@pytest.fixture
async def client(
    engine: AsyncEngine, store_settings: Settings, stored: dict[str, int]
) -> AsyncIterator[TestClient]:
    await create_admin(engine)
    settings = netflow_settings(store_settings)
    with api_client(settings) as test_client:
        login(test_client)
        yield test_client


def window() -> dict[str, str]:
    return {"from": T0.isoformat(), "to": END.isoformat()}


async def test_api_netflow_routes(client: TestClient, stored: dict[str, int]) -> None:
    senders = client.get("/api/traffic/top", params={**window(), "dimension": "sender",
                                                     "source": "netflow"})  # fmt: skip
    assert senders.status_code == 200, senders.text
    assert senders.json()["items"][0]["key"] == "192.0.2.10"
    usage = client.get("/api/traffic/interfaces", params=window()).json()
    assert {d["source"] for d in usage["devices"]} == {"netflow"}
    state = client.get("/api/traffic/status", params=window()).json()
    (assignment,) = state["assignments"]
    assert (assignment["port"], assignment["state"], assignment["device_id"]) == (
        2055,
        "resolved",
        stored["srx"],
    )
    assert state["drops_by_port"] == {}
    bad = client.get("/api/traffic/top", params={**window(), "dimension": "sender",
                                                 "source": "ipfix"})  # fmt: skip
    assert bad.status_code == 422

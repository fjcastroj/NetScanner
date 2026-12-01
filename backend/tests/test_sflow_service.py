# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The sFlow receiver service (add-sflow-analysis tasks 3.2 to 3.4, sflow-receiver spec)."""

from __future__ import annotations

import asyncio
import logging
import socket
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.core.db import create_engine
from netscanner.sflow import service as service_module
from netscanner.sflow.service import SflowService
from netscanner.store import traffic
from netscanner.store.models import (
    discovery_settings,
    sflow_drops,
    sflow_receptions,
    traffic_interface_aggregates,
)

from .conftest import all_rows_text
from .sflow_db import make_device
from .sflow_lab import gen

pytestmark = pytest.mark.db

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
UNKNOWN_AGENT = "192.0.2.99"


class Wall:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


async def until(condition: Callable[[], object], timeout: float = 10.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        if asyncio.get_running_loop().time() > deadline:
            raise AssertionError("condition not reached")
        await asyncio.sleep(0.02)


def two_free_ports() -> int:
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as a:
            a.bind(("127.0.0.1", 0))
            first = a.getsockname()[1]
            if first + 1 > 65535:
                continue
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as b:
                try:
                    b.bind(("127.0.0.1", first + 1))
                except OSError:
                    continue
                return first
    raise AssertionError("no two consecutive free UDP ports")


@pytest.fixture
async def lab(engine: AsyncEngine) -> dict[str, int]:
    async with engine.begin() as conn:
        sw1 = await make_device(
            conn, "lab-sw-01", "10.99.0.2", if_names={524: "ge-0/0/23", 525: "ge-0/0/24"}
        )
        sw2 = await make_device(conn, "lab-sw-02", "10.99.0.3")
        await conn.execute(update(discovery_settings).values(allowed_ranges=["10.99.0.0/24"]))
    return {"sw1": sw1, "sw2": sw2}


def sflow_settings(base: Settings, **overrides: object) -> Settings:
    return base.model_copy(update={"sflow_interval": 60, **overrides})


async def test_real_sockets_on_a_range_of_two_ports(
    engine: AsyncEngine,
    store_settings: Settings,
    lab: dict[str, int],
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    port = two_free_ports()
    settings = sflow_settings(store_settings, sflow_ports=f"{port}-{port + 1}")
    wall = Wall(T0 + timedelta(seconds=1))
    service = SflowService(settings, engine, wall=wall)
    stop = asyncio.Event()
    task = asyncio.create_task(service.run(stop, host="127.0.0.1"))
    try:
        await until(lambda: service.agents_loaded)
        payloads = [e.payload for e in gen.Timeline().interval_emissions(0)]
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for n, payload in enumerate(payloads):
                sock.sendto(payload, ("127.0.0.1", port + n % 2))
            sock.sendto(gen.datagram([], agent=UNKNOWN_AGENT), ("127.0.0.1", port))
            sock.sendto(gen.netflow_v9(0), ("127.0.0.1", port + 1))
        await until(lambda: sum(a.datagrams for a in service.aggregator.agents.values()) == 10)
        await until(lambda: sum(service.aggregator.drops.values()) == 2)
        wall.now = T0 + timedelta(seconds=61)
        await until(lambda: not service.pending and service.aggregator.start > T0)
    finally:
        stop.set()
        await task

    async with engine.connect() as conn:
        (reception,) = (await conn.execute(select(sflow_receptions))).mappings().all()
        inbound = await conn.scalar(
            select(traffic_interface_aggregates.c.in_bytes).where(
                traffic_interface_aggregates.c.if_index == gen.IF_IN
            )
        )
        drops = {
            (r.reason, r.protocol): r.count for r in (await conn.execute(select(sflow_drops))).all()
        }
    assert reception["device_id"] == lab["sw1"]
    assert reception["datagrams"] == 10
    # The source address is recorded as seen, and used for nothing.
    assert str(reception["source_address"]) == "127.0.0.1"
    assert inbound == gen.expected_interval(0).in_bytes
    assert drops == {("unknown_agent", ""): 1, ("other_protocol", "netflow/9"): 1}
    assert UNKNOWN_AGENT not in await all_rows_text(engine)
    assert UNKNOWN_AGENT not in caplog.text


async def test_database_unavailable_then_back(
    engine: AsyncEngine, store_settings: Settings, lab: dict[str, int], closed_port: int
) -> None:
    settings = sflow_settings(store_settings)
    wall = Wall(T0)
    service = SflowService(settings, engine, wall=wall)
    await service.refresh_agents()
    agent_map = service.acceptor.map
    broken = create_engine(store_settings.model_copy(update={"db_port": closed_port}))
    try:
        service.engine = broken
        lab_datagram = gen.datagram([], agent=gen.AGENT)
        intervals = service_module.PENDING_INTERVALS + 2
        for k in range(intervals):
            wall.now = T0 + timedelta(seconds=60 * k + 1)
            service.receive(lab_datagram, "192.0.2.254")
            wall.now = T0 + timedelta(seconds=60 * (k + 1))
            service.next_store = 0.0
            await service.step()
        assert service.acceptor.map is agent_map  # the failed refresh kept the map
        assert len(service.pending) == service_module.PENDING_INTERVALS
        assert service.discarded == 2
    finally:
        await broken.dispose()

    service.engine = engine
    service.next_store = 0.0
    await service.step()
    assert not service.pending
    async with engine.connect() as conn:
        receptions = await traffic.count_rows(conn, sflow_receptions)
        lost = await conn.scalar(
            select(sflow_drops.c.count).where(sflow_drops.c.reason == "store_unavailable")
        )
    assert receptions == service_module.PENDING_INTERVALS
    assert lost == 2


async def test_scope_change_within_the_refresh(
    engine: AsyncEngine, store_settings: Settings, lab: dict[str, int]
) -> None:
    service = SflowService(sflow_settings(store_settings), engine, wall=Wall(T0))
    await service.refresh_agents()
    service.receive(gen.datagram([], agent=gen.AGENT), "192.0.2.254")
    async with engine.begin() as conn:
        await conn.execute(update(discovery_settings).values(allowed_ranges=["10.99.0.3/32"]))
    await service.refresh_agents()
    service.receive(gen.datagram([], agent=gen.AGENT), "192.0.2.254")
    assert service.aggregator.drops == {("out_of_scope", ""): 1}
    assert sum(a.datagrams for a in service.aggregator.agents.values()) == 1


def test_a_bug_never_stops_the_reception(
    store_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = create_engine(store_settings)
    service = SflowService(sflow_settings(store_settings), engine, wall=Wall(T0))

    def broken(data: bytes, now: float) -> None:
        raise RuntimeError("bug")

    monkeypatch.setattr(service.acceptor, "decide", broken)
    service.receive(b"anything", "192.0.2.254")  # logged by class name, not raised

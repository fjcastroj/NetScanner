# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow v5 records, sampling and the receiver service (add-netflow-v5-input 5.1, 5.4)."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

import pytest
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.core.db import create_engine
from netscanner.flows.aggregate import FlowAggregator
from netscanner.netflow.decode import Datagram, decode
from netscanner.netflow.records import add_datagram, convert
from netscanner.netflow.sequence import SequenceTracker
from netscanner.sflow.service import SflowService
from netscanner.store import traffic
from netscanner.store.models import (
    discovery_settings,
    flow_drops,
    flow_receptions,
    traffic_interface_aggregates,
    traffic_top_aggregates,
)

from .conftest import all_rows_text
from .sflow_db import make_device
from .sflow_lab import gen, nfgen

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
SRX = "10.99.0.13"
NO_ROUTES = Path("/nonexistent/route")  # no gateway known


def decoded(data: bytes) -> Datagram:
    d = decode(data)
    assert isinstance(d, Datagram)
    return d


def one(flow: nfgen.Flow5, **header: object) -> Datagram:
    args: dict[str, object] = {"uptime_ms": 120_000, "unix_secs": 1, "sequence": 1}
    args.update(header)
    return decoded(nfgen.datagram([flow], **args))  # type: ignore[arg-type]


# A flow 30 s long ending 10 s before the export at 9:01:50: wholly in 9:01.
INSIDE = nfgen.Flow5("192.0.2.10", "198.51.100.20", 509, 510, 2, 3000, 80_000, 110_000, 51000, 443)
RECEIVED = T0 + timedelta(seconds=110)


def converted(flow: nfgen.Flow5 = INSIDE, **header: object) -> list:
    return convert(
        one(flow, **header), RECEIVED, interval_seconds=60, active_timeout_seconds=1800
    ).parts


# --- sampling and conversion (task 5.1) --------------------------------------------


@pytest.mark.parametrize("interval", [0, 1])
@pytest.mark.parametrize("mode", [0, 1, 2, 3])
def test_unsampled_header(mode: int, interval: int) -> None:
    ((start, record),) = converted(mode=mode, interval=interval)
    assert start == T0 + timedelta(seconds=60)
    assert (record.basis, record.rate, record.bytes, record.packets) == ("counted", None, 3000, 2)
    assert (record.input, record.output, record.ip_protocol) == (509, 510, 6)


@pytest.mark.parametrize("mode", [1, 2])
def test_sampled_header(mode: int) -> None:
    # netflow-receiver spec: mode 1, interval 100, 2 packets and 3 000 octets.
    ((_, record),) = converted(mode=mode, interval=100)
    assert (record.basis, record.rate, record.apportioned) == ("sampled", 100, False)
    agg = FlowAggregator(60, 20, T0 + timedelta(seconds=60))
    agg.reception(3, ip_address(SRX), RECEIVED, None).add(record)
    flushed = agg.rollover(T0, force=True)
    assert flushed is not None
    (iface, _) = flushed.records[0].interfaces
    assert (iface.inbound.bytes, iface.inbound.frames) == (300_000, 200)
    assert iface.inbound.variance == pytest.approx(100 * 99 * 3000**2 / 2)


@pytest.mark.parametrize("mode", [0, 3])
def test_sampled_with_an_unknown_mode(mode: int) -> None:
    out = convert(
        one(INSIDE, mode=mode, interval=50),
        RECEIVED,
        interval_seconds=60,
        active_timeout_seconds=1800,
    )
    ((_, record),) = out.parts
    assert (record.basis, record.rate) == ("sampled", 50)
    assert out.counts == {"sampling_mode_unknown": 1}


def test_interface_zero_is_no_interface() -> None:
    ((_, record),) = converted(replace(INSIDE, output=0))
    assert (record.input, record.output) == (509, None)


def test_unsampled_flow_across_a_boundary() -> None:
    # From 9:00:10 to 9:01:40: 50 s before the boundary and 40 s after it.
    crossing = replace(INSIDE, first_ms=20_000, last_ms=110_000, octets=9000, packets=30)
    parts = converted(crossing)
    assert [(s, r.basis, r.bytes, r.packets) for s, r in parts] == [
        (T0, "apportioned", 5000, 16),
        (T0 + timedelta(seconds=60), "apportioned", 4000, 14),
    ]


def test_sampled_flow_across_a_boundary() -> None:
    crossing = replace(INSIDE, first_ms=20_000, last_ms=110_000, octets=9000, packets=30)
    parts = converted(crossing, mode=1, interval=10)
    full = 10 * 9 * 9000**2 / 30
    assert [(r.basis, r.apportioned, r.bytes) for _, r in parts] == [
        ("sampled", True, 5000),
        ("sampled", True, 4000),
    ]
    assert parts[0][1].variance == pytest.approx(full * (5 / 9) ** 2)
    assert parts[1][1].variance == pytest.approx(full * (4 / 9) ** 2)


def test_rate_changed_between_datagrams() -> None:
    agg = FlowAggregator(60, 20, T0 + timedelta(seconds=60))
    tracker = SequenceTracker()
    for n, rate in enumerate((100, 200)):
        add_datagram(
            agg, tracker, one(INSIDE, mode=1, interval=rate, sequence=1 + n),
            device_id=3, exporter=ip_address(SRX), port=2055,
            method="netflow-port-assignment", evidence={}, received_at=RECEIVED, source=None,
            active_timeout_seconds=1800, key_limit=10_000,
        )  # fmt: skip
    flushed = agg.rollover(T0, force=True)
    assert flushed is not None
    (iface, _) = flushed.records[0].interfaces
    assert (iface.min_rate, iface.max_rate) == (100, 200)
    assert iface.inbound.bytes == 3000 * 100 + 3000 * 200


def test_timing_flags_are_counted() -> None:
    late = replace(INSIDE, last_ms=150_000)  # 30 s after the export
    out = convert(one(late), RECEIVED, interval_seconds=60, active_timeout_seconds=1800)
    assert out.counts == {"flow_time_invalid": 1}
    ((start, record),) = out.parts
    assert (start, record.basis) == (T0 + timedelta(seconds=60), "apportioned")


# --- the service (task 5.4) ------------------------------------------------------------


class Wall:
    def __init__(self, now: datetime) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
async def srx(engine: AsyncEngine) -> int:
    async with engine.begin() as conn:
        device = await make_device(
            conn, "srx-01", SRX, if_names={nfgen.IF_IN: "ge-0/0/0", nfgen.IF_OUT: "ge-0/0/1"}
        )
        await make_device(conn, "lab-sw-01", "10.99.0.2")
        await conn.execute(update(discovery_settings).values(allowed_ranges=["10.99.0.0/24"]))
    return device


def netflow_settings(base: Settings, **overrides: object) -> Settings:
    values = {
        "sflow_interval": 60,
        "netflow_ports": "2055-2056",
        "netflow_exporters": f"2055={SRX}",
        **overrides,
    }
    return base.model_copy(update=values)


async def feed(service: SflowService, wall: Wall, timeline: nfgen.Timeline, intervals: int) -> None:
    """The generator's datagrams at their offsets from T0, then every interval closed."""
    for k in range(intervals):
        for e in timeline.interval_emissions(k):
            wall.now = T0 + timedelta(seconds=e.offset)
            port = 2055 if e.port == 0 else 2056
            service.receive(e.payload, SRX, port)
    wall.now = T0 + timedelta(seconds=60 * intervals + 1)
    service.close_interval(wall.now)
    await service.store_pending()


@pytest.mark.db
async def test_three_intervals_of_the_generator(
    engine: AsyncEngine, store_settings: Settings, srx: int
) -> None:
    wall = Wall(T0)
    service = SflowService(netflow_settings(store_settings), engine, wall=wall)
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    await feed(service, wall, nfgen.Timeline(), 3)
    async with engine.connect() as conn:
        receptions = (
            (await conn.execute(select(flow_receptions).order_by(flow_receptions.c.interval_start)))
            .mappings()
            .all()
        )
        rows = (
            await conn.execute(
                select(
                    traffic_interface_aggregates.c.reception_id,
                    traffic_interface_aggregates.c.interval_start,
                    traffic_interface_aggregates.c.basis,
                    traffic_interface_aggregates.c.in_bytes,
                    traffic_interface_aggregates.c.origin,
                ).where(traffic_interface_aggregates.c.if_index == nfgen.IF_IN)
            )
        ).all()
    assert [r["protocol"] for r in receptions] == ["netflow/5"] * 3
    assert {r["attribution_method"] for r in receptions} == {"netflow-port-assignment"}
    assert {r["listen_port"] for r in receptions} == {2055}
    assert [r["flows"] for r in receptions] == [29, 30, 30]
    assert all(r["lost_flows"] == 0 for r in receptions)
    ids = [r["id"] for r in receptions]
    by_interval: dict[datetime, dict[str, int]] = {}
    for reception_id, start, basis, in_bytes, origin in rows:
        own = receptions[ids.index(reception_id)]["interval_start"]
        key = start or own
        by_interval.setdefault(key, {})
        by_interval[key][basis] = by_interval[key].get(basis, 0) + in_bytes
        assert origin == ("observed" if basis == "counted" else "inferred")
    # Interval 0 and 1 are final once interval 2's datagram has arrived.
    for k in (0, 1):
        expected = nfgen.expected_interval(k)
        got = by_interval[T0 + timedelta(seconds=60 * k)]
        assert got.get("counted", 0) == expected.counted_bytes
        assert got.get("apportioned", 0) == expected.apportioned_bytes
    # The late part: interval 0's third of the long flow came with interval 1's datagram.
    late = [r for r in rows if r[1] == T0]
    assert len(late) == 1 and late[0][0] == ids[1] and late[0][2] == "apportioned"


@pytest.mark.db
async def test_lost_flows_and_drops(
    engine: AsyncEngine, store_settings: Settings, srx: int
) -> None:
    wall = Wall(T0)
    service = SflowService(netflow_settings(store_settings), engine, wall=wall)
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    timeline = nfgen.Timeline(drop_every=2, probe=True)
    await feed(service, wall, timeline, 3)
    service.receive(nfgen.sample_datagram()[:-3], SRX, 2055)  # malformed
    service.receive(gen.netflow_v9(0), SRX, 2055)
    wall.now = T0 + timedelta(seconds=60 * 3 + 30)
    service.close_interval(wall.now, force=True)
    await service.store_pending()
    async with engine.connect() as conn:
        lost = await conn.scalar(
            select(flow_receptions.c.lost_flows).where(flow_receptions.c.listen_port == 2055)
            .order_by(flow_receptions.c.interval_start.desc()).limit(1)
        )  # fmt: skip
        drops: dict[tuple, int] = {}
        for r in (await conn.execute(select(flow_drops))).all():
            key = (r.reason, r.protocol, r.listen_port)
            drops[key] = drops.get(key, 0) + r.count  # one row per interval
    # Datagram 2 (interval 1, 30 records) was withheld: counted when interval 2's arrived.
    assert lost == 30
    assert timeline.withheld == [1]
    # The probe stream on the unassigned port has no source attribution: dropped.
    assert drops[("unknown_exporter", "netflow/5", 2056)] == 3
    assert drops[("malformed", "netflow/5", 2055)] == 1
    assert drops[("other_protocol", "netflow/9", None)] == 1


@pytest.mark.db
async def test_source_attribution_on_the_second_port(
    engine: AsyncEngine, store_settings: Settings, srx: int
) -> None:
    wall = Wall(T0)
    settings = netflow_settings(store_settings, netflow_source_attribution=True)
    service = SflowService(settings, engine, wall=wall)
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    await feed(service, wall, nfgen.Timeline(probe=True), 2)
    async with engine.connect() as conn:
        methods = {
            (r.listen_port, r.attribution_method)
            for r in (await conn.execute(select(flow_receptions))).all()
        }
    assert methods == {(2055, "netflow-port-assignment"), (2056, "netflow-source-address")}


@pytest.mark.db
async def test_sflow_on_the_assigned_port_counts_a_mismatch(
    engine: AsyncEngine, store_settings: Settings, srx: int
) -> None:
    wall = Wall(T0 + timedelta(seconds=1))
    service = SflowService(netflow_settings(store_settings), engine, wall=wall)
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    service.receive(gen.datagram([], agent="10.99.0.2"), "192.0.2.254", 2055)
    service.receive(gen.datagram([], agent="10.99.0.2", seq=2), "192.0.2.254", 6343)
    service.close_interval(T0 + timedelta(seconds=61))
    await service.store_pending()
    async with engine.connect() as conn:
        (r,) = (await conn.execute(select(flow_receptions))).mappings().all()
    assert (r["protocol"], r["assignment_mismatch"], r["datagrams"]) == ("sflow/5", 1, 2)
    assert r["attribution_evidence"] == {"assignment_mismatch_ports": {"2055": 1}}


@pytest.mark.db
async def test_database_unavailable_keeps_netflow_intervals(
    engine: AsyncEngine, store_settings: Settings, srx: int, closed_port: int
) -> None:
    wall = Wall(T0)
    service = SflowService(netflow_settings(store_settings), engine, wall=wall)
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    broken = create_engine(store_settings.model_copy(update={"db_port": closed_port}))
    timeline = nfgen.Timeline()
    try:
        service.engine = broken
        for k in range(2):
            for e in timeline.interval_emissions(k):
                wall.now = T0 + timedelta(seconds=e.offset)
                service.receive(e.payload, SRX, 2055)
            wall.now = T0 + timedelta(seconds=60 * (k + 1))
            service.next_store = 0.0
            await service.step()
        assert len(service.pending) == 2
    finally:
        await broken.dispose()
    service.engine = engine
    service.next_store = 0.0
    await service.step()
    assert not service.pending
    async with engine.connect() as conn:
        assert await traffic.count_rows(conn, flow_receptions) == 2
        assert await traffic.count_rows(conn, traffic_top_aggregates) > 0


@pytest.mark.db
async def test_nothing_of_dropped_netflow_is_stored(
    engine: AsyncEngine, store_settings: Settings, srx: int, caplog: pytest.LogCaptureFixture
) -> None:
    service = SflowService(netflow_settings(store_settings), engine, wall=Wall(T0))
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    stranger = replace(INSIDE, src="203.0.113.77", dst="203.0.113.78")
    service.receive(
        nfgen.datagram([stranger], uptime_ms=1, unix_secs=1, sequence=1), "203.0.113.9", 2056
    )
    service.close_interval(T0 + timedelta(seconds=61))
    await service.store_pending()
    text = await all_rows_text(engine)
    for address in ("203.0.113.77", "203.0.113.78", "203.0.113.9"):
        assert address not in text and address not in caplog.text

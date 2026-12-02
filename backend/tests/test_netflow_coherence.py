# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Coherence of NetFlow with SNMP polling (add-netflow-v5-input task 7.1, design D12)."""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.polling.rates import EventCount, OctetRate, RateGap, RatePoint
from netscanner.sflow import coherence
from netscanner.sflow.service import SflowService
from netscanner.store.models import discovery_settings
from netscanner.traffic.estimates import Sum
from netscanner.traffic.netflow_coherence import (
    LEFT_OUT,
    NetflowInterval,
    compare,
    counter_increase,
    render,
)
from netscanner.traffic.reading import Provisional

from .sflow_db import make_device
from .sflow_lab import nfgen
from .test_netflow_service import NO_ROUTES, SRX, Wall, feed, netflow_settings

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
FINAL = Provisional(T0 + timedelta(days=1), 1800)
IFACE_ID, IF_INDEX, DEVICE = 77, 509, 3
NONE = EventCount(None)


def point(start_s: float, end_s: float, in_octets: int | None, *, flags: frozenset = frozenset(),
          out_octets: int | None = 0) -> RatePoint:  # fmt: skip
    return RatePoint(
        start=T0 + timedelta(seconds=start_s),
        end=T0 + timedelta(seconds=end_s),
        interval_s=end_s - start_s,
        sample_ids=(1, 2),
        query_ids=(1, 2),
        in_octets=OctetRate(None, in_octets, flags=flags),
        out_octets=OctetRate(None, out_octets),
        in_errors=NONE,
        out_errors=NONE,
        in_discards=NONE,
        out_discards=NONE,
    )


def interval(
    start_s: int,
    counted: int = 990_000,
    frames: int = 1000,
    *,
    sampled: Sum | None = None,
    if_index: int = IF_INDEX,
    interface_id: int | None = IFACE_ID,
) -> NetflowInterval:
    i = NetflowInterval(DEVICE, if_index, interface_id, T0 + timedelta(seconds=start_s), 60)
    if counted:
        i.inbound.add("counted", Sum(counted, frames, flows=12))
    if sampled is not None:
        i.inbound.add("sampled", sampled)
    return i


def test_counts_and_counters_agree() -> None:
    # traffic-analysis spec: 990 000 bytes in 1 000 packets against 1 000 000 octets.
    report = compare(
        [interval(0)], {IFACE_ID: [point(-30, 30, 1_000_000), point(30, 90, 1_000_000)]}, FINAL
    )
    (row,) = report.rows
    assert (row.device, row.interface, row.direction, row.interval, row.flows) == (
        1,
        1,
        "in",
        1,
        12,
    )
    assert row.error == pytest.approx(-0.01)
    assert row.l2_error == pytest.approx(0.008)
    assert row.bound is None
    text = render(report)
    assert (
        "row device 1 interface 1 in interval 1: flows 12 error -1.0% l2_error +0.8% bound n/a"
        in text
    )
    assert "summary in: compared 1, within 1, median_error -1.0%, median_l2_error +0.8%" in text
    (total,) = report.totals
    assert total.interval is None and total.error == pytest.approx(-0.01)


def test_counter_increase_from_overlapping_pairs() -> None:
    series = [point(-30, 30, 600_000), point(30, 90, 1_200_000)]
    octets, coverage, restarted = counter_increase(series, T0, 60, "in")
    assert octets == pytest.approx(300_000 + 600_000)
    assert coverage == pytest.approx(1.0) and not restarted


def test_sampled_values_carry_their_bound() -> None:
    variance = 4e10
    sampled = Sum(1_000_000, 1000, 200, variance, 100, 100)
    report = compare(
        [interval(0, counted=0, sampled=sampled)], {IFACE_ID: [point(0, 60, 1_000_000)]}, FINAL
    )
    (row,) = report.rows
    assert row.bound == pytest.approx(1.96 * math.sqrt(variance) / 1_000_000)


@pytest.mark.parametrize(
    ("series", "intervals", "reason"),
    [
        ({}, [interval(0)], "no_polling"),
        ({IFACE_ID: [point(0, 60, 1)]}, [interval(0, interface_id=None)], "no_polling"),
        ({IFACE_ID: [point(0, 30, 500_000)]}, [interval(0)], "incomplete_counters"),
        ({IFACE_ID: [point(0, 60, 500_000, flags=frozenset({"unreliable"}))]}, [interval(0)],
         "incomplete_counters"),
        ({IFACE_ID: [point(0, 30, 500_000),
                     RateGap(T0 + timedelta(seconds=30), T0 + timedelta(seconds=60), (2, 3), (2, 3),
                             "agent_restart")]}, [interval(0)], "counter_restart"),
        ({IFACE_ID: [point(0, 60, 0)]}, [interval(0)], "zero_increase"),
    ],
)  # fmt: skip
def test_rows_left_out(series: dict, intervals: list, reason: str) -> None:
    report = compare(intervals, series, FINAL)
    assert report.rows == []
    assert report.left_out == {reason: 1}


def test_provisional_intervals_are_left_out() -> None:
    soon = Provisional(T0 + timedelta(minutes=5), 1800)
    report = compare([interval(0)], {IFACE_ID: [point(0, 60, 1_000_000)]}, soon)
    assert report.left_out == {"provisional": 1}


def test_fixed_format_and_nothing_identifying() -> None:
    intervals = [interval(0), interval(60), interval(0, if_index=510, interface_id=78)]
    series = {IFACE_ID: [point(0, 120, 2_000_000)], 78: [point(0, 60, 1_000_000)]}
    text = render(compare(intervals, series, FINAL))
    line = re.compile(
        r"(row|total) device \d+ interface \d+ (in|out) (interval \d+|all): flows \d+"
        r" error [+-]\d+\.\d% l2_error [+-]\d+\.\d% bound (n/a|\d+\.\d%)"
        r"|summary (in|out): compared \d+, within \d+, median_error ([+-]\d+\.\d%|n/a),"
        r" median_l2_error ([+-]\d+\.\d%|n/a)"
        r"|left_out [a-z_]+: \d+"
    )
    lines = text.splitlines()
    assert all(line.fullmatch(x) for x in lines), lines
    assert [x.split(":")[0] for x in lines if x.startswith("left_out")] == [
        f"left_out {r}" for r in LEFT_OUT
    ]
    for token in ("509", "510", "990000", "990 000", "2026", "09:0", "srx", SRX):
        assert token not in text


def test_unsupported_pairs_exit_2(capsys: pytest.CaptureFixture[str]) -> None:
    assert coherence.main(["--source", "sflow", "--counters", "snmp"]) == 2
    assert coherence.main(["--source", "netflow", "--counters", "sflow"]) == 2
    assert "supported" in capsys.readouterr().err


@pytest.mark.db
async def test_lab_netflow_without_polling(
    engine: AsyncEngine, store_settings: Settings, capsys: pytest.CaptureFixture[str]
) -> None:
    async with engine.begin() as conn:
        await make_device(
            conn, "srx-01", SRX, if_names={nfgen.IF_IN: "ge-0/0/0", nfgen.IF_OUT: "ge-0/0/1"}
        )
        await conn.execute(update(discovery_settings).values(allowed_ranges=["10.99.0.0/24"]))
    wall = Wall(T0)
    service = SflowService(netflow_settings(store_settings), engine, wall=wall)
    service.route_table = NO_ROUTES
    await service.refresh_agents()
    await feed(service, wall, nfgen.Timeline(), 3)
    report = await coherence.run_netflow(store_settings, T0, T0 + timedelta(minutes=10))
    text = render(report)
    assert report.rows == [] and report.left_out["no_polling"] > 0
    for token in ("srx-01", "ge-0/0/0", SRX, str(nfgen.IF_IN), "192.0.2.10"):
        assert token not in text

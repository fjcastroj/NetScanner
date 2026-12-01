# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Reading of traffic data and deviations (add-sflow-analysis tasks 4.1, 4.2; D7, D9)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.traffic import deviations as dev
from netscanner.traffic.estimates import Counter, counter_rates
from netscanner.traffic.reading import interface_usage, status, top

from .sflow_db import T0, make_device
from .sflow_lab import gen
from .sflow_stored import INTERVAL, store_lab_intervals

pytestmark = pytest.mark.db

PARAMS = dev.Parameters(factor=3.0, baseline_intervals=12, min_baseline=6, min_samples=30)


@pytest.fixture
async def sw1(engine: AsyncEngine) -> int:
    async with engine.begin() as conn:
        return await make_device(
            conn, "lab-sw-01", "10.99.0.2", if_names={524: "ge-0/0/23", 525: "ge-0/0/24"}
        )


# --- Counter-sample rates (D7) ------------------------------------------------------


def test_two_counter_samples_sixty_seconds_apart() -> None:
    a = Counter(T0, 0, 0)
    b = Counter(T0 + timedelta(seconds=60), 75_000_000, 0)
    rates = counter_rates(a, b)
    assert rates["in"]["bits_per_second"] == 10_000_000
    assert (rates["in"]["origin"], rates["in"]["method"]) == ("observed", "counter-delta")


def test_counter_decrease_gives_no_rate() -> None:
    a = Counter(T0, 5000, 10)
    b = Counter(T0 + timedelta(seconds=60), 4000, 20)
    rates = counter_rates(a, b)
    assert rates["in"] == {"bits_per_second": None, "reason": "counter_decrease"}
    assert rates["out"]["bits_per_second"] == 10 * 8 / 60


# --- Interface usage, top and status (4.1) -------------------------------------------


async def test_interface_usage_of_the_lab(engine: AsyncEngine, sw1: int) -> None:
    await store_lab_intervals(engine, sw1, 2)
    async with engine.connect() as conn:
        usage = await interface_usage(conn, T0, T0 + timedelta(minutes=30))
    (device,) = usage["devices"]
    assert (device["sys_name"], device["seconds"]) == ("lab-sw-01", 2 * INTERVAL)
    by_index = {i["if_index"]: i for i in device["interfaces"]}
    inbound = by_index[gen.IF_IN]
    exp = gen.expected_interval(0)
    assert (inbound["name"], inbound["in_inventory"]) == ("ge-0/0/23", True)
    total = inbound["in"]
    assert (total["bytes"], total["samples"]) == (2 * exp.in_bytes, 2 * exp.samples)
    assert (total["origin"], total["method"]) == ("inferred", "sflow-sample-scaling")
    assert (total["min_rate"], total["max_rate"]) == (256, 1024)
    assert total["bits_per_second"] == 2 * exp.in_bytes * 8 / 120
    assert total["relative_error_95"] > 0
    first, second = inbound["intervals"]
    assert first["counter"] is None  # no counter sample before the first interval
    rate = second["counter"]["in"]
    assert (rate["origin"], rate["method"]) == ("observed", "counter-delta")
    assert rate["bits_per_second"] == exp.in_bytes * 8 / 60
    assert by_index[gen.IF_OUT]["out"]["bytes"] == 2 * exp.in_bytes


async def test_no_data_is_not_zero_traffic(engine: AsyncEngine, sw1: int) -> None:
    await store_lab_intervals(engine, sw1, 1)
    async with engine.connect() as conn:
        later = await interface_usage(conn, T0 + timedelta(hours=1), T0 + timedelta(hours=2))
        usage = await interface_usage(conn, T0, T0 + timedelta(hours=2))
    assert later["devices"] == []
    (device,) = usage["devices"]
    assert device["seconds"] == INTERVAL  # only the interval the agent sent


async def test_top_senders_and_other(engine: AsyncEngine, sw1: int) -> None:
    await store_lab_intervals(engine, sw1, 2)
    async with engine.connect() as conn:
        result = await top(conn, T0, T0 + timedelta(minutes=30), "sender", 2)
        protocols = await top(conn, T0, T0 + timedelta(minutes=30), "protocol", 20, sw1)
    exp = gen.expected_interval(0)
    assert [i["key"] for i in result["items"]] == ["192.0.2.10", "192.0.2.11"]
    assert result["items"][0]["bytes"] == 2 * exp.senders["192.0.2.10"]
    assert result["other"]["bytes"] == 2 * exp.senders["192.0.2.12"]
    assert result["total_bytes"] == 2 * exp.in_bytes
    assert result["items"][0]["origin"] == "inferred"
    assert {i["key"] for i in protocols["items"]} == {"tcp/443", "udp/53", "icmp"}
    assert protocols["other"] is None


async def test_status(engine: AsyncEngine, sw1: int) -> None:
    drops = {("unknown_agent", ""): 1, ("other_protocol", "netflow/9"): 2}
    await store_lab_intervals(engine, sw1, 2, drops=drops)
    async with engine.connect() as conn:
        result = await status(conn, T0, T0 + timedelta(minutes=30))
    assert [a["datagrams"] for a in result["accepted"]] == [10, 10]
    assert result["accepted"][0]["sys_name"] == "lab-sw-01"
    assert result["accepted_total"] == 20
    assert result["drops_by_reason"] == {"unknown_agent": 2, "other_protocol": 4}
    assert result["drops_by_protocol"] == {"netflow/9": 4}


# --- Deviations (4.2) -----------------------------------------------------------------


async def test_spike_in_the_lab(engine: AsyncEngine, sw1: int) -> None:
    await store_lab_intervals(engine, sw1, gen.SPIKE_AFTER + 1)
    spike = T0 + timedelta(seconds=gen.SPIKE_AFTER * INTERVAL)
    async with engine.connect() as conn:
        result = await dev.deviations(conn, spike, spike + timedelta(minutes=1), PARAMS, INTERVAL)
    found = {(d["dimension"], d["key"]): d for d in result["deviations"]}
    sender = found[("sender", "192.0.2.10")]
    assert sender["interval_start"] == spike
    assert (sender["origin"], sender["method"]) == ("inferred", "sflow-mean-deviation")
    ev = sender["evidence"]
    assert ev["factor"] == 3.0
    assert ev["mean_bytes"] == gen.expected_interval(0).senders["192.0.2.10"]
    assert len(ev["baseline_intervals"]) == 12
    assert ev["samples"] == 240
    assert ("interface", f"{gen.IF_IN}/in") in found
    assert ("sender", "192.0.2.11") not in found
    # Before the spike there is nothing to report.
    async with engine.connect() as conn:
        quiet = await dev.deviations(conn, T0, spike, PARAMS, INTERVAL)
    assert quiet["deviations"] == []


async def test_too_few_samples_is_insufficient(engine: AsyncEngine, sw1: int) -> None:
    await store_lab_intervals(engine, sw1, gen.SPIKE_AFTER + 1)
    spike = T0 + timedelta(seconds=gen.SPIKE_AFTER * INTERVAL)
    strict = dev.Parameters(3.0, 12, 6, min_samples=500)
    async with engine.connect() as conn:
        result = await dev.deviations(conn, spike, spike + timedelta(minutes=1), strict, INTERVAL)
    assert result["deviations"] == []
    reasons = {(i["key"], i["reason"]) for i in result["insufficient"]}
    assert ("192.0.2.10", "insufficient_samples") in reasons


def points(values: list[tuple[int, int]]) -> list[dev.Point]:
    return [
        dev.Point(T0 + timedelta(seconds=INTERVAL * n), b, s) for n, (b, s) in enumerate(values)
    ]


def test_new_key_short_baseline_and_lookback() -> None:
    lookback = timedelta(seconds=INTERVAL * 48)
    until = T0 + timedelta(days=1)
    series = {
        (1, "sender", "new"): points([(10**9, 500)]),
        (1, "sender", "short"): points([(100, 50)] * 3 + [(10**6, 500)]),
        (1, "sender", "other-gap"): [
            dev.Point(T0, 100, 50),
            dev.Point(T0 + lookback + timedelta(seconds=INTERVAL), 10**6, 500),
        ],
    }
    found, insufficient = dev.evaluate(series, T0, until, PARAMS, lookback)
    assert found == []
    assert [(i["key"], i["reason"]) for i in insufficient] == [("short", "short_baseline")]

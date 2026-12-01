# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Coherence of estimates with counter samples (add-sflow-analysis task 4.3, D17)."""

from __future__ import annotations

import math
import re
from datetime import timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.sflow import coherence
from netscanner.traffic.estimates import Counter, Sum
from netscanner.traffic.reading import CounterRow, InterfaceRow

from .sflow_db import T0, make_device
from .sflow_stored import INTERVAL, store_lab_intervals

A, B = T0, T0 + timedelta(seconds=INTERVAL)
DEV, IFX = 7, 524


def est(bytes_: int, samples: int, variance: float = 0.0, drops: int = 0) -> Sum:
    return Sum(bytes_, bytes_ // 100, samples, variance, 100, 100, drops)


def counter(start, at_seconds: float, in_octets: int, out_octets: int = 0) -> CounterRow:
    return CounterRow(
        DEV, IFX, start, Counter(T0 + timedelta(seconds=at_seconds), in_octets, out_octets)
    )


def iface(start, inbound: Sum, outbound: Sum | None = None) -> InterfaceRow:
    return InterfaceRow(DEV, start, INTERVAL, IFX, None, inbound, outbound or Sum())


def test_estimate_and_counters_agree() -> None:
    variance = 1e9
    report = coherence.compare(
        [iface(B, est(1_020_000, 400, variance))],
        [counter(A, 40, 5_000_000), counter(B, 100, 6_000_000)],
        min_samples=30,
    )
    (row,) = report.rows
    assert (row.device, row.interface, row.direction, row.interval) == (1, 1, "in", 1)
    assert row.samples == 400
    assert row.error == pytest.approx(0.02)
    assert row.bound == pytest.approx(1.96 * math.sqrt(variance) / 1_020_000)
    text = coherence.render(report)
    assert "row device 1 interface 1 in interval 1: samples 400 error +2.0% bound " in text
    assert "summary in: compared 1, within_bound 1," in text


def test_counter_increase_scaled_to_the_interval() -> None:
    # 1 000 000 octets over 50 s stand for 1 200 000 over a 60 s interval.
    report = coherence.compare(
        [iface(B, est(1_200_000, 400))],
        [counter(A, 45, 0), counter(B, 95, 1_000_000)],
        min_samples=30,
    )
    assert report.rows[0].error == pytest.approx(0.0)


def test_rows_left_out() -> None:
    estimates = [iface(A, est(1, 400)), iface(B, est(1, 400), est(1, 400))]
    counters = [counter(A, 40, 5_000, 7), counter(B, 100, 4_000, 7)]
    report = coherence.compare(estimates, counters, min_samples=30)
    assert report.rows == []
    # A: no counter sample before it (both directions); B in: decrease; B out: no increase.
    assert report.left_out == {
        "missing_counter_sample": 2,
        "counter_decrease": 1,
        "zero_increase": 1,
    }
    text = coherence.render(report)
    assert "left_out counter_decrease: 1" in text
    assert "summary in: compared 0" in text


def test_thin_rows_are_printed_and_not_summarised() -> None:
    report = coherence.compare(
        [iface(B, est(500_000, 12))],
        [counter(A, 40, 0), counter(B, 100, 1_000_000)],
        min_samples=30,
    )
    (row,) = report.rows
    assert row.thin
    text = coherence.render(report)
    assert "row device 1 interface 1 in interval 1: samples 12 error -50.0%" in text
    assert text.splitlines()[0].endswith(" thin")
    assert "summary in: compared 0," in text


@pytest.mark.db
async def test_lab_data_agrees_and_identifies_nothing(
    engine: AsyncEngine, store_settings: Settings
) -> None:
    async with engine.begin() as conn:
        sw1 = await make_device(
            conn, "lab-sw-01", "10.99.0.2", if_names={524: "ge-0/0/23", 525: "ge-0/0/24"}
        )
    await store_lab_intervals(engine, sw1, 4)
    settings = store_settings.model_copy(update={"sflow_min_samples": 30})
    report = await coherence.run(settings, T0 - timedelta(hours=1), T0 + timedelta(hours=1))
    text = coherence.render(report)
    # Intervals 2 to 4 have a counter sample in the interval before: 3 rows per direction
    # of the two interfaces that carry traffic in that direction.
    usable = [r for r in report.rows if r.samples >= 30]
    assert len(usable) == 6
    assert all(abs(r.error) < 1e-9 for r in usable)
    assert "summary in: compared 3, within_bound 3, median_error +0.0%" in text
    totals = [r for r in report.totals if r.samples]
    assert totals and all(abs(r.error) < 1e-9 for r in totals)
    for forbidden in ("lab-sw-01", "10.99.0.2", "524", "525", "ge-0/0", "2026"):
        assert forbidden not in text, forbidden
    allowed = re.compile(
        r"(row|total) device \d+ interface \d+ (in|out) (interval \d+|all): samples \d+ "
        r"error [+-]\d+\.\d% bound (\d+\.\d%|n/a)( thin)?( samples_dropped)?"
        r"|summary (in|out): compared \d+, within_bound \d+, median_error ([+-]\d+\.\d%|n/a),"
        r" median_abs_error (\d+\.\d%|n/a), samples_dropped_rows \d+"
        r"|left_out [a-z_]+: \d+"
    )
    assert all(allowed.fullmatch(line) for line in text.splitlines()), text


def test_command_exits_2_without_data(
    store_settings: Settings, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    async def empty(settings, since, until):  # type: ignore[no-untyped-def]
        return coherence.Report()

    monkeypatch.setattr(coherence, "run", empty)
    monkeypatch.setattr(coherence, "load_settings_or_exit", lambda: store_settings)
    assert coherence.main([]) == coherence.EXIT_NO_DATA
    assert "no interval" in capsys.readouterr().err

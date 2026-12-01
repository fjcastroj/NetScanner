# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Stored sFlow intervals of the lab pattern, through the real aggregator and store."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.sflow.aggregate import Aggregator
from netscanner.sflow.decode import Datagram, decode
from netscanner.store import traffic

from .sflow_db import T0
from .sflow_lab import gen

INTERVAL = 60


async def store_lab_intervals(
    engine: AsyncEngine,
    device_id: int,
    intervals: int,
    *,
    start: datetime = T0,
    top_n: int = 20,
    drops: dict[tuple[str, str], int] | None = None,
) -> None:
    timeline = gen.Timeline(interval=INTERVAL)
    for k in range(intervals):
        begin = start + timedelta(seconds=k * INTERVAL)
        agg = Aggregator(INTERVAL, top_n, begin)
        for e in timeline.interval_emissions(k):
            d = decode(e.payload)
            assert isinstance(d, Datagram)
            agg.add(device_id, d, start + timedelta(seconds=e.offset), None)
        for (reason, protocol), n in (drops or {}).items():
            for _ in range(n):
                agg.drop(reason, protocol)
        flushed = agg.rollover(begin + timedelta(seconds=INTERVAL))
        assert flushed is not None
        async with engine.begin() as conn:
            for record in flushed.records:
                await traffic.store_interval(conn, record)
            await traffic.record_drops(conn, begin, INTERVAL, flushed.drops.counts)

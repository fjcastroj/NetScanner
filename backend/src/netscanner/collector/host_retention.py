# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Hourly retention of end-host data in the collector (add-host-location D9).

Independent of the polling loop, so it runs whether or not any interface is
monitored. It starts once interrupted runs were marked, applies
``NETSCANNER_HOST_RETENTION`` at once and then every hour. Only counts are
logged, never an address; a database failure is logged by category and the
next attempt waits for the collector's check interval.
"""

from __future__ import annotations

import asyncio
import logging
import time

from netscanner.collector.polling import Clock, Sleep, wait_or_stop
from netscanner.core.config import Settings
from netscanner.core.db import classify_db_error
from netscanner.hosts.retention import purge_host_data
from netscanner.store.service import Store

log = logging.getLogger("netscanner.collector")

RETENTION_EVERY = 3600.0  # seconds (D9)


class HostRetentionLoop:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = wait_or_stop,
    ) -> None:
        self.store = store
        self.retention = settings.host_retention
        self.check_interval = float(settings.collector_check_interval)
        self.clock = clock
        self.sleep = sleep
        self.next_run = 0.0

    async def run(self, stop: asyncio.Event, ready: asyncio.Event) -> None:
        """Until ``stop``; starts once interrupted runs were marked (``ready``)."""
        waiters = [asyncio.create_task(ready.wait()), asyncio.create_task(stop.wait())]
        try:
            await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for waiter in waiters:
                waiter.cancel()
        while not stop.is_set():
            try:
                await self.step(stop)
            except Exception as exc:  # the database: wait and try again
                log.warning("host retention: database unavailable (%s)", classify_db_error(exc))
                await self.sleep(stop, self.check_interval)

    async def step(self, stop: asyncio.Event) -> None:
        """Apply the retention if due, then wait until the next one is due."""
        if self.clock() >= self.next_run:
            await purge_host_data(self.store, self.retention)
            self.next_run = self.clock() + RETENTION_EVERY
        await self.sleep(stop, max(0.0, self.next_run - self.clock()))

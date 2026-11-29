# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The polling loop of the collector (add-interface-polling D2, D13).

It runs next to the discovery loop and uses the same ``BoundedClient``, so one
request in flight per device and the limit of devices at a time hold for
both together. Neither loop has priority: each request waits for the
device's lock and the device semaphore in turn.

Every ``NETSCANNER_MONITOR_INTERVAL`` seconds, counted from the start of the
previous cycle, it creates a ``polling`` run with frozen parameters (none if
nothing is selected), claims it and runs it. A cycle that lasted longer than
the interval makes the next one start at the later of the previous start
plus the interval and the previous end plus a 60-second pause; that late
cycle records ``overrun`` and ``late_by_s`` in its summary, and three late
cycles in a row log a warning with their run ids. Once an hour it applies
the retention of samples. Stopping cancels a cycle in progress: the run stays
``running`` and the next start marks it interrupted.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable

from netscanner.core.config import Settings
from netscanner.core.db import classify_db_error
from netscanner.polling.cycle import CredentialCheck, create_cycle, execute_cycle
from netscanner.snmp import SnmpClient
from netscanner.store.runs import PollingLimits
from netscanner.store.service import Store

log = logging.getLogger("netscanner.collector")

PAUSE_AFTER_OVERRUN = 60.0  # seconds (D2)
RETENTION_EVERY = 3600.0  # seconds (D13)
OVERRUN_WARNING = 3

Clock = Callable[[], float]
Sleep = Callable[[asyncio.Event, float], Awaitable[None]]


async def wait_or_stop(stop: asyncio.Event, seconds: float) -> None:
    if seconds <= 0:
        return
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), timeout=seconds)


def next_start(previous: tuple[float, float] | None, interval: float) -> float | None:
    """When the next cycle is due; None means now (no previous cycle)."""
    if previous is None:
        return None
    start, end = previous
    nominal = start + interval
    if end - start > interval:
        return max(nominal, end + PAUSE_AFTER_OVERRUN)
    return nominal


class PollingLoop:
    def __init__(
        self,
        settings: Settings,
        store: Store,
        client: SnmpClient,
        credentials: CredentialCheck,
        *,
        clock: Clock = time.monotonic,
        sleep: Sleep = wait_or_stop,
    ) -> None:
        self.store = store
        self.client = client
        self.credentials = credentials
        self.interval = float(settings.monitor_interval)
        self.limits = PollingLimits(
            max_datagrams=settings.monitor_max_datagrams,
            max_varbinds=settings.monitor_max_varbinds,
        )
        self.retention = settings.monitor_retention
        self.check_interval = settings.collector_check_interval
        self.clock = clock
        self.sleep = sleep
        self.previous: tuple[float, float] | None = None  # start and end of the last cycle
        self.consecutive_overruns = 0
        self.late_runs: list[int] = []
        self.next_retention = 0.0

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
                log.warning("polling loop: database unavailable (%s)", classify_db_error(exc))
                await self.sleep(stop, self.check_interval)

    async def step(self, stop: asyncio.Event) -> None:
        """Wait until the next cycle is due, apply retention if due, run one cycle."""
        due = next_start(self.previous, self.interval)
        if due is not None and due > self.clock():
            await self.sleep(stop, due - self.clock())
            if stop.is_set():
                return
        if self.clock() >= self.next_retention:
            counts = await self.store.apply_retention(self.retention)
            self.next_retention = self.clock() + RETENTION_EVERY
            if any(counts.values()):
                log.info("polling retention: %s", counts)
        await self.cycle()

    async def cycle(self) -> int | None:
        start = self.clock()
        run_id = await create_cycle(self.store, self.limits, claim=True)
        if run_id is None:
            self.previous = (start, start)  # nothing selected: no run, no datagram
            return None
        overrun = self.previous is not None and (
            self.previous[1] - self.previous[0] > self.interval
        )
        late_by = (
            0.0 if self.previous is None else max(0.0, start - self.previous[0] - self.interval)
        )
        if overrun:
            self.consecutive_overruns += 1
            self.late_runs = [*self.late_runs, run_id][-OVERRUN_WARNING:]
        else:
            self.consecutive_overruns, self.late_runs = 0, []
        schedule = {
            "overrun": overrun,
            "late_by_s": round(late_by, 3) if overrun else 0.0,
            "consecutive_overruns": self.consecutive_overruns,
        }
        status = await execute_cycle(self.store, self.client, self.credentials, run_id, schedule)
        if self.consecutive_overruns >= OVERRUN_WARNING:
            # Run ids and counts only, never an address (design, Risks).
            log.warning(
                "polling: %s consecutive cycles started late (runs %s)",
                self.consecutive_overruns,
                ", ".join(str(r) for r in self.late_runs),
            )
        log.info("polling run %s %s", run_id, status)
        self.previous = (start, self.clock())
        return run_id

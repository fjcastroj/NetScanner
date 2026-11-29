# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The polling loop of the collector (add-interface-polling task 4.1, design D2, D7).

Timing is tested with a fake clock and a cycle that only advances it; the
two loops together run the real collector against scripted agents.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.collector import polling as polling_loop
from netscanner.collector.polling import PAUSE_AFTER_OVERRUN, PollingLoop, next_start
from netscanner.collector.service import run_collector
from netscanner.core.config import Settings
from netscanner.core.db import create_engine
from netscanner.polling.cycle import create_cycle
from netscanner.snmp.walker import SnmpLimits
from netscanner.store.runs import PollingLimits
from netscanner.store.service import Store

from . import test_polling_cycle
from .discovery_run import Network, create_run, lab_client
from .polling_run import counter_device, rows, select, set_scope
from .snmp_agent import ScriptedAgent
from .test_polling_cycle import COMMUNITY, A, Devices

pytestmark = pytest.mark.db
INTERVAL = 300
LIMITS = SnmpLimits(timeout=2, retries=0)
# The scripted lab of the cycle tests: sw-a and sw-b, discovered and in scope.
devices = test_polling_cycle.devices
secret_key = test_polling_cycle.secret_key


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    async def sleep(self, stop: asyncio.Event, seconds: float) -> None:
        self.now += max(seconds, 0.0)


@pytest.fixture
def timed(devices: Devices, monkeypatch: pytest.MonkeyPatch, store_settings: Settings):
    """A loop on a fake clock whose cycles take the durations the test gives."""
    clock = FakeClock()
    durations: list[float] = []
    starts: list[tuple[float, int, dict]] = []
    store = Store(devices.engine)

    async def fake_execute(store_, client, credentials, run_id, schedule):
        starts.append((clock.now, run_id, schedule))
        clock.now += durations.pop(0)
        await store.finish_run(run_id, "completed", summary=schedule)
        return "completed"

    monkeypatch.setattr(polling_loop, "execute_cycle", fake_execute)
    settings = store_settings.model_copy(update={"monitor_interval": INTERVAL})
    loop = PollingLoop(settings, store, None, None, clock=clock, sleep=clock.sleep)  # type: ignore[arg-type]
    return loop, clock, durations, starts


async def steps(loop: PollingLoop, n: int) -> None:
    stop = asyncio.Event()
    for _ in range(n):
        await loop.step(stop)


# --- Scheduling --------------------------------------------------------------------------------


def test_next_start_rule() -> None:
    assert next_start(None, 300) is None  # first cycle: now
    assert next_start((0, 100), 300) == 300  # from the previous start, not its end
    assert next_start((0, 400), 300) == 400 + PAUSE_AFTER_OVERRUN  # 60 s after an overrun
    assert next_start((0, 301), 300) == 361
    assert next_start((0, 300), 300) == 300  # exactly the interval is not an overrun


async def test_no_run_while_nothing_is_selected(
    devices: Devices,
    store_settings: Settings,
) -> None:
    loop = PollingLoop(store_settings, Store(devices.engine), None, None)  # type: ignore[arg-type]
    before = devices.a.requests + devices.b.requests
    assert await loop.cycle() is None
    assert await rows(devices.engine, "SELECT id FROM collection_runs WHERE kind = 'polling'") == []
    assert devices.a.requests + devices.b.requests == before  # not one datagram


async def test_interval_counted_from_the_previous_start(timed, devices: Devices) -> None:
    loop, _clock, durations, starts = timed
    await select(devices.engine, devices.a_if[1])
    durations += [100, 100, 100]
    await steps(loop, 3)
    assert [s[0] for s in starts] == [0, 300, 600]
    assert all(not s[2]["overrun"] and s[2]["late_by_s"] == 0 for s in starts)


async def test_overrun_pause_of_60_seconds_and_late_by(timed, devices: Devices) -> None:
    loop, _clock, durations, starts = timed
    await select(devices.engine, devices.a_if[1])
    durations += [400, 100, 100]
    await steps(loop, 3)
    # Lasted 400 s > 300 s: the next starts at max(0 + 300, 400 + 60) = 460, not at once.
    assert [s[0] for s in starts] == [0, 460, 760]
    assert starts[1][2] == {"overrun": True, "late_by_s": 160.0, "consecutive_overruns": 1}
    assert starts[2][2]["overrun"] is False and starts[2][2]["consecutive_overruns"] == 0
    [summary] = await rows(
        devices.engine, "SELECT summary FROM collection_runs WHERE id = :r", r=starts[1][1]
    )
    assert summary["summary"]["late_by_s"] == 160.0


async def test_warning_and_count_after_three_overruns(
    timed,
    devices: Devices,
    caplog: pytest.LogCaptureFixture,
) -> None:
    loop, _clock, durations, starts = timed
    await select(devices.engine, devices.a_if[1])
    durations += [400, 400, 400, 400]
    with caplog.at_level(logging.WARNING, logger="netscanner.collector"):
        await steps(loop, 4)
    assert [s[0] for s in starts] == [0, 460, 920, 1380]  # the 60 s pause every time
    assert [s[2]["consecutive_overruns"] for s in starts] == [0, 1, 2, 3]
    warnings = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    late = [s[1] for s in starts[1:]]
    assert warnings == [
        f"polling: 3 consecutive cycles started late (runs {', '.join(map(str, late))})"
    ]
    assert A not in warnings[0] and "10.99" not in warnings[0]  # run ids only, no address
    # The count the monitoring list will report.
    assert await Store(devices.engine).consecutive_overruns() == 3


# --- Both loops with one client ------------------------------------------------------------------


async def collect(
    engine: AsyncEngine,
    settings: Settings,
    secret_key: str,
    network: Network,
    until,
    limits: SnmpLimits = LIMITS,
    timeout: float = 60,
) -> None:
    settings = settings.model_copy(
        update={"collector_poll_interval": 0.1, "collector_check_interval": 0.2}
    )
    collector_engine = create_engine(settings)
    client, _ = lab_client(collector_engine, secret_key, network, snmp_limits=limits)
    stop = asyncio.Event()
    task = asyncio.create_task(
        run_collector(settings, stop, engine=collector_engine, client=client)
    )
    try:
        async with asyncio.timeout(timeout):
            while not await until():  # noqa: ASYNC110 - polls the database
                await asyncio.sleep(0.05)
    finally:
        stop.set()
        await asyncio.wait_for(task, timeout=15)


async def statuses(engine: AsyncEngine) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for r in await rows(engine, "SELECT kind, status FROM collection_runs ORDER BY id"):
        found.setdefault(r["kind"], []).append(r["status"])
    return found


async def active_credential(engine: AsyncEngine) -> int:
    [r] = await rows(engine, "SELECT id FROM snmp_credentials WHERE active")
    return r["id"]


async def test_cycle_and_discovery_never_two_requests_in_flight_to_one_device(
    devices: Devices,
    store_settings: Settings,
) -> None:
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    devices.a.behaviour.delay = 0.05  # every answer takes a while: requests overlap
    devices.a.max_in_flight = 0
    store = Store(devices.engine)
    discovery = await create_run(
        store, seeds=[A], credential_id=await active_credential(devices.engine)
    )

    async def both_done() -> bool:
        s = await statuses(devices.engine)
        return s.get("discovery", [None])[-1] == "completed" and "completed" in s.get("polling", [])

    await collect(
        devices.engine, store_settings.model_copy(update={"monitor_max_varbinds": 9}),
        devices.secret_key, devices.network, both_done,
    )  # fmt: skip
    times = {
        r["kind"]: r
        for r in await rows(
            devices.engine,
            "SELECT kind, started_at, finished_at FROM collection_runs"
            " WHERE id = :d OR kind = 'polling' ORDER BY id",
            d=discovery,
        )
    }
    # They ran at the same time against the same device...
    assert times["polling"]["started_at"] < times["discovery"]["finished_at"]
    assert times["discovery"]["started_at"] < times["polling"]["finished_at"]
    # ...and the device never had two requests in flight.
    assert devices.a.max_in_flight == 1
    print(f"\n[concurrency] same device: max_in_flight {devices.a.max_in_flight}")


async def test_both_loops_share_the_device_limit_and_both_finish(
    devices: Devices,
    store_settings: Settings,
) -> None:
    group: dict[str, int] = {}
    discovered = {
        f"10.99.0.{n}": ScriptedAgent(counter_device(f"sw-{n}", 2), community=COMMUNITY)
        for n in (41, 42, 43)
    }
    for agent in (devices.a, devices.b, *discovered.values()):
        agent.group = group
        agent.behaviour.delay = 0.05
    for i in (1, 2, 3, 4):
        await select(devices.engine, devices.a_if[i])
    await select(devices.engine, devices.b_if[1])
    store = Store(devices.engine)
    async with discovered["10.99.0.41"], discovered["10.99.0.42"], discovered["10.99.0.43"]:
        network = Network(
            {**devices.network.ports, **{a: g.port for a, g in discovered.items()}},
            default=devices.network.default,
        )
        await create_run(
            store, seeds=list(discovered), credential_id=await active_credential(devices.engine)
        )

        async def both_done() -> bool:
            s = await statuses(devices.engine)
            return s.get("discovery", [None])[-1] == "completed" and "completed" in s.get(
                "polling", []
            )

        await collect(
            devices.engine, store_settings.model_copy(update={"monitor_max_varbinds": 9}),
            devices.secret_key, network, both_done,
            limits=SnmpLimits(timeout=2, retries=0, max_devices=2),
        )  # fmt: skip
    # Five devices, two loops, one client: never more than two devices at a time, and
    # both the discovery run and the polling cycle completed (no loop starved).
    assert group["max"] == 2
    s = await statuses(devices.engine)
    assert s["discovery"][-1] == "completed" and s["polling"][-1] == "completed"
    print(
        f"\n[concurrency] max_devices=2: at most {group['max']} devices in flight; both completed"
    )


async def test_running_cycle_is_interrupted_at_restart_and_the_next_runs(
    devices: Devices,
    store_settings: Settings,
) -> None:
    store = Store(devices.engine)
    left = await store.create_run("polling", {})
    assert await store.claim_pending_run(("polling",)) == left  # a collector died mid-cycle
    await select(devices.engine, devices.a_if[1])

    async def next_completed() -> bool:
        return (await statuses(devices.engine)).get("polling", [])[1:] == ["completed"]

    await collect(
        devices.engine, store_settings, devices.secret_key, devices.network, next_completed
    )
    assert (await statuses(devices.engine))["polling"] == ["interrupted", "completed"]


async def test_pending_cycle_is_interrupted_and_the_next_uses_current_scope(
    devices: Devices,
    store_settings: Settings,
) -> None:
    store = Store(devices.engine)
    await select(devices.engine, devices.a_if[1])
    left = await create_cycle(store, PollingLimits(max_datagrams=2000, max_varbinds=33))
    assert left is not None
    await select(devices.engine, devices.b_if[1])
    await set_scope(devices.engine, [test_polling_cycle.LAB], [f"{A}/32"])
    requests_before = devices.a.requests, devices.b.requests

    async def next_completed() -> bool:
        return (await statuses(devices.engine)).get("polling", [])[1:] == ["completed"]

    await collect(
        devices.engine, store_settings, devices.secret_key, devices.network, next_completed
    )
    abandoned, fresh = await rows(
        devices.engine,
        "SELECT id, status, started_at FROM collection_runs WHERE kind = 'polling' ORDER BY id",
    )
    assert (abandoned["id"], abandoned["status"], abandoned["started_at"]) == (
        left,
        "interrupted",
        None,
    )
    assert [str(item) for item in (await store.polling_parameters(fresh["id"])).exclusions] == [
        f"{A}/32"
    ]
    assert devices.a.requests == requests_before[0]
    assert devices.b.requests > requests_before[1]
    assert await rows(devices.engine, "SELECT DISTINCT run_id FROM interface_samples") == [
        {"run_id": fresh["id"]}
    ]


async def test_clean_stop_leaves_the_cycle_running_until_the_next_start(
    devices: Devices,
    store_settings: Settings,
) -> None:
    devices.a.behaviour.delay = 3.0
    await select(devices.engine, devices.a_if[1])
    before = devices.a.requests
    settings = store_settings.model_copy(
        update={"collector_poll_interval": 0.1, "collector_check_interval": 0.2}
    )
    collector_engine = create_engine(settings)
    client, _ = lab_client(
        collector_engine, devices.secret_key, devices.network,
        snmp_limits=SnmpLimits(timeout=10, retries=0),
    )  # fmt: skip
    stop = asyncio.Event()
    task = asyncio.create_task(
        run_collector(settings, stop, engine=collector_engine, client=client)
    )
    async with asyncio.timeout(20):
        while devices.a.requests == before:  # noqa: ASYNC110 - the cycle's request in flight
            await asyncio.sleep(0.02)
    stop.set()
    await asyncio.wait_for(task, timeout=5)  # stops without waiting for the answer
    assert (await statuses(devices.engine))["polling"] == ["running"]
    assert await rows(devices.engine, "SELECT id FROM interface_samples") == []
    marked = await Store(devices.engine).mark_interrupted_runs()
    assert len(marked) == 1


async def test_retention_runs_once_an_hour_with_the_default(
    timed, devices: Devices, monkeypatch
) -> None:
    loop, _clock, durations, _starts = timed
    calls: list[timedelta] = []

    async def spy(retention: timedelta, batch: int = 1000) -> dict[str, int]:
        calls.append(retention)
        return {"samples": 0}

    monkeypatch.setattr(loop.store, "apply_retention", spy)
    await select(devices.engine, devices.a_if[1])
    durations += [100] * 14  # 14 cycles at 300 s: 0 .. 3900 s
    await steps(loop, 14)
    assert calls == [timedelta(days=7), timedelta(days=7)]  # at 0 s and after an hour

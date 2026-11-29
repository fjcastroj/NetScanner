# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Agent restarts and their check after a discovery run (add-interface-polling 4.2, D9).

Three cycles give sysUpTime 8 640 000, then 100 (the agent restarted: the
second cycle records it, copying the names of the selected interfaces), then
200. The pair of the last two samples is a rate, flagged while the restart
is unverified and after it according to the check of a later discovery run.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

import pytest
from pysnmp.proto import rfc1902

from netscanner.polling.rates import RatePoint
from netscanner.polling.series import interface_series
from netscanner.snmp.walker import SnmpLimits
from netscanner.store.service import Store

from . import test_polling_cycle
from .discovery_run import claim_and_run, create_run
from .polling_run import FAST, UPTIME, if_oid, ifx_oid, rows, select
from .snmp_agent import ScriptedAgent, oid
from .test_collector_polling import active_credential, collect, statuses
from .test_polling_cycle import A, B, Devices

pytestmark = pytest.mark.db
devices = test_polling_cycle.devices
secret_key = test_polling_cycle.secret_key

SINCE = datetime(2000, 1, 1, tzinfo=UTC)


async def device_of(devices: Devices, interface_id: int) -> int:
    [r] = await rows(
        devices.engine, "SELECT device_id FROM interfaces WHERE id = :i", i=interface_id
    )
    return r["device_id"]


async def restart(devices: Devices, agent: ScriptedAgent, interfaces: list[int], first: int = 1):
    """Select the interfaces and run three cycles across a restart of ``agent``.

    ``first`` is the number of GETs of the device's first cycle (two for the
    32-bit fallback), all answered with the uptime before the restart.
    """
    agent.behaviour.sequences[UPTIME] = [rfc1902.TimeTicks(8_640_000)] * first + [
        rfc1902.TimeTicks(100),
        rfc1902.TimeTicks(200),
    ]
    for interface in interfaces:
        await select(devices.engine, interface)
    done = [await devices.cycle() for _ in range(3)]
    assert [d.summary["restarts_detected"] for d in done] == [0, 1, 0]
    [record] = await rows(devices.engine, "SELECT * FROM agent_restarts")
    assert record["run_id"] == done[1].run_id and record["checked_at"] is None
    assert [c["interface_id"] for c in record["interfaces"]] == interfaces
    return record


async def rediscover(devices: Devices, seed: str, limits: SnmpLimits = FAST) -> int:
    store = Store(devices.engine)
    created = await create_run(
        store, seeds=[seed], credential_id=await active_credential(devices.engine)
    )
    found = await claim_and_run(
        devices.engine, devices.secret_key, devices.network, created, snmp_limits=limits
    )
    assert found.status == "completed"
    return found.run_id


async def last_point(devices: Devices, interface_id: int) -> RatePoint:
    series = await interface_series(
        Store(devices.engine), interface_id, await device_of(devices, interface_id),
        SINCE, datetime.now(UTC) + timedelta(hours=1),
    )  # fmt: skip
    assert [type(p).__name__ for p in series] == ["RateGap", "RatePoint"]
    assert series[0].reason == "agent_restart"
    return series[-1]


VALUES = ("in_octets", "out_octets", "in_errors", "out_errors", "in_discards", "out_discards")


def unreliable(point: RatePoint) -> bool:
    """Every value of the point is flagged ``unreliable`` (the flag is per value, D8)."""
    flagged = ["unreliable" in getattr(point, name).flags for name in VALUES]
    assert all(flagged) or not any(flagged)
    return all(flagged)


async def checked(devices: Devices) -> dict:
    [record] = await rows(devices.engine, "SELECT * FROM agent_restarts")
    return record


async def test_restart_without_discovery_is_not_verified(devices: Devices) -> None:
    await restart(devices, devices.a, [devices.a_if[1]])
    point = await last_point(devices, devices.a_if[1])
    assert "mapping_not_verified" in point.flags and unreliable(point)


async def test_same_names_after_discovery_remove_the_flags(devices: Devices) -> None:
    await restart(devices, devices.a, [devices.a_if[1], devices.a_if[2]])
    run_id = await rediscover(devices, A)
    assert len(await Store(devices.engine).check_restarts(run_id)) == 1
    record = await checked(devices)
    assert record["checked_at"] is not None
    assert record["if_table_query_id"] is not None and record["if_xtable_query_id"] is not None
    assert record["results"] == {str(devices.a_if[1]): "same", str(devices.a_if[2]): "same"}
    for i in (1, 2):
        point = await last_point(devices, devices.a_if[i])
        assert not point.flags & {"mapping_not_verified", "mapping_changed"}
        assert not unreliable(point)


async def test_different_if_name_is_changed(devices: Devices) -> None:
    await restart(devices, devices.a, [devices.a_if[1], devices.a_if[2]])
    devices.a.data[ifx_oid(1, 2)] = rfc1902.OctetString("renamed")  # ifName.2
    run_id = await rediscover(devices, A)
    await Store(devices.engine).check_restarts(run_id)
    record = await checked(devices)
    assert record["results"] == {str(devices.a_if[1]): "same", str(devices.a_if[2]): "changed"}
    changed = await last_point(devices, devices.a_if[2])
    assert "mapping_changed" in changed.flags and unreliable(changed)
    same = await last_point(devices, devices.a_if[1])
    assert "mapping_changed" not in same.flags and not unreliable(same)


async def test_if_index_missing_from_the_complete_query_is_changed(devices: Devices) -> None:
    await restart(devices, devices.a, [devices.a_if[1], devices.a_if[2]])
    agent = devices.a
    for column in range(1, 23):
        agent.data.pop(if_oid(column, 2), None)
        agent.data.pop(ifx_oid(column, 2), None)
    agent._order = sorted(agent.data)  # interface 2 is gone after the restart
    run_id = await rediscover(devices, A)
    await Store(devices.engine).check_restarts(run_id)
    record = await checked(devices)
    assert record["results"] == {str(devices.a_if[1]): "same", str(devices.a_if[2]): "changed"}


async def test_partial_if_xtable_walk_is_not_checked(devices: Devices) -> None:
    await restart(devices, devices.a, [devices.a_if[1]])
    # The ifXTable walk gets one answer, then the agent is silent for it.
    devices.a.behaviour.silent_under = (oid("1.3.6.1.2.1.31.1.1"), 1)
    run_id = await rediscover(devices, A, SnmpLimits(timeout=0.3, retries=0, max_repetitions=2))
    queries = await rows(
        devices.engine,
        "SELECT outcome FROM snmp_queries WHERE run_id = :r AND mib_object = 'IF-MIB::ifXTable'",
        r=run_id,
    )
    assert [q["outcome"] for q in queries] == ["partial"]  # the walk was cut
    assert await Store(devices.engine).check_restarts(run_id) == []
    record = await checked(devices)
    assert record["checked_at"] is None and record["results"] is None
    point = await last_point(devices, devices.a_if[1])
    assert "mapping_not_verified" in point.flags and unreliable(point)


async def test_device_without_if_xtable_is_checked_with_if_table_alone(devices: Devices) -> None:
    # sw-b has 32-bit counters and no ifXTable: two GETs in its first cycle.
    await restart(devices, devices.b, [devices.b_if[1]], first=2)
    run_id = await rediscover(devices, B)
    [query] = await rows(
        devices.engine,
        "SELECT outcome FROM snmp_queries WHERE run_id = :r AND mib_object = 'IF-MIB::ifXTable'",
        r=run_id,
    )
    assert query["outcome"] in ("not_available", "empty")
    assert len(await Store(devices.engine).check_restarts(run_id)) == 1
    record = await checked(devices)
    assert record["if_table_query_id"] is not None and record["if_xtable_query_id"] is None
    assert record["results"] == {str(devices.b_if[1]): "same"}


# --- The hook in the collector ---------------------------------------------------------------


async def test_collector_checks_restarts_when_a_discovery_run_closes(
    devices: Devices, store_settings
) -> None:
    await restart(devices, devices.a, [devices.a_if[1]])
    store = Store(devices.engine)
    discovery = await create_run(
        store, seeds=[A], credential_id=await active_credential(devices.engine)
    )

    async def is_checked() -> bool:
        return (await checked(devices))["checked_at"] is not None

    await collect(devices.engine, store_settings, devices.secret_key, devices.network, is_checked)
    [run] = await rows(
        devices.engine, "SELECT status FROM collection_runs WHERE id = :r", r=discovery
    )
    assert run["status"] == "completed"
    assert (await checked(devices))["results"] == {str(devices.a_if[1]): "same"}


async def test_failed_check_does_not_change_the_discovery_run(
    devices: Devices,
    store_settings,
    monkeypatch,
    caplog,
) -> None:
    await restart(devices, devices.a, [devices.a_if[1]])
    calls: list[int] = []

    async def broken(self, run_id: int) -> list[int]:
        calls.append(run_id)
        raise RuntimeError("check failed with secret-looking detail")

    monkeypatch.setattr(Store, "check_restarts", broken)
    store = Store(devices.engine)
    discovery = await create_run(
        store, seeds=[A], credential_id=await active_credential(devices.engine)
    )

    async def closed_and_checked() -> bool:
        return (await statuses(devices.engine))["discovery"][-1] == "completed" and calls == [
            discovery
        ]

    with caplog.at_level(logging.WARNING, logger="netscanner.collector"):
        await collect(
            devices.engine, store_settings, devices.secret_key, devices.network, closed_and_checked
        )
    [run] = await rows(
        devices.engine,
        "SELECT status, error_category, finished_at FROM collection_runs WHERE id = :r",
        r=discovery,
    )
    assert run["status"] == "completed" and run["error_category"] is None
    assert run["finished_at"] is not None
    messages = [r.getMessage() for r in caplog.records]
    assert f"restart check after discovery run {discovery} failed (RuntimeError)" in messages
    assert not any("secret-looking" in m for m in messages)  # class name only
    assert (await checked(devices))["checked_at"] is None  # still unverified

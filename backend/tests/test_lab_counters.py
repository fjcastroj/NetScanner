# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The moving counters of the lab under snmpsim (add-interface-polling 6, design D11).

lab-sw-01 is served by its own snmpsim process, which is restarted with the
same data on the same port, as a lab container would be. Its sysUpTime and
the ifHCInOctets of ifIndex 524 grow with time; after the restart both start
again from their initial values, and the pair across the restart is an
agent restart, not a counter reset.
"""

from __future__ import annotations

import asyncio
import shutil
import time
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest

from netscanner.polling.rates import RateGap, Sample, rate_pair
from netscanner.snmp.pysnmp_client import PySnmpClient
from netscanner.snmp.walker import SnmpLimits

from .conftest import (
    LAB_COMMUNITY,
    LAB_DATA,
    _answers,
    _lab_unavailable,
    _start_snmpsim,
    _stop_snmpsim,
    _v3_user,
    _wait_ready,
    _workdir,
    free_udp_port,
)
from .snmp_agent import oid
from .snmp_targets import RESOLVER, authorized

pytestmark = pytest.mark.lab

UPTIME = oid("1.3.6.1.2.1.1.3.0")
HC_IN_524 = oid("1.3.6.1.2.1.31.1.1.1.6.524")
HOST = "127.0.0.1"


@dataclass(frozen=True)
class Reading:
    at: datetime
    uptime: int  # hundredths of a second
    octets: int


def read(port: int) -> Reading:
    async def get() -> Reading:
        client = PySnmpClient(RESOLVER, SnmpLimits(timeout=2, retries=1))
        result = await client.get(authorized(HOST, port, LAB_COMMUNITY), [UPTIME, HC_IN_524])
        assert str(result.outcome) == "ok", result
        return Reading(datetime.now(UTC), int(result.values[UPTIME]), int(result.values[HC_IN_524]))

    return asyncio.run(get())


def sample(i: int, reading: Reading) -> Sample:
    return Sample(
        id=i, query_id=i, selection_id=1, sampled_at=reading.at, counter_width=64,
        sys_uptime=reading.uptime, in_octets=reading.octets, out_octets=0, in_errors=0,
        out_errors=0, in_discards=0, out_discards=0, discontinuity_time=0,
        speed_bps=10**9, if_type=6,
    )  # fmt: skip


def test_restarting_the_simulator_is_an_agent_restart(
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    uv = shutil.which("uv")
    if uv is None:
        _lab_unavailable("uv is not installed")
    v3 = _v3_user()
    port = free_udp_port()
    with _workdir(tmp_path_factory, "lab-restart") as (work, as_root):
        if as_root:  # snmpsim drops to nobody, which must reach the run folders below
            work.chmod(0o777)
        data = work / "data"
        data.mkdir()
        shutil.copyfile(LAB_DATA / "lab-sw-01.snmprec", data / f"{LAB_COMMUNITY}.snmprec")

        def start(run: str):
            # Same data and port each time; a cache of its own per run, as a
            # container restart starts with an empty /tmp.
            run_dir = work / run
            run_dir.mkdir()
            process, log = _start_snmpsim(uv, run_dir, data, HOST, port, v3, as_root)  # type: ignore[arg-type]
            try:
                _wait_ready([process], lambda: _answers(HOST, port, LAB_COMMUNITY))
            except BaseException:
                _stop_snmpsim(process, log)
                raise
            return process, log

        process, log = start("first")
        try:
            first = read(port)
            time.sleep(3)
            before = read(port)
        finally:
            _stop_snmpsim(process, log)
        process, log = start("second")
        try:
            after = read(port)
        finally:
            _stop_snmpsim(process, log)

    # sysUpTime and the counter move: 100 hundredths and about 1 250 000 octets a second.
    elapsed = (before.at - first.at).total_seconds()
    assert before.uptime > first.uptime
    assert abs((before.uptime - first.uptime) - 100 * elapsed) < 100
    assert abs((before.octets - first.octets) / elapsed - 1_250_000) < 125_000

    # After the restart both start again: the new uptime is below the last one before it.
    assert after.uptime < before.uptime
    assert after.octets < before.octets
    gap = rate_pair(sample(1, before), sample(2, after))
    assert isinstance(gap, RateGap) and gap.reason == "agent_restart"
    # With a constant sysUpTime, as before section 6, the same pair was a counter reset.
    frozen = Reading(after.at, before.uptime, after.octets)
    point = rate_pair(sample(1, before), sample(2, frozen))
    assert point.in_octets.reason == "counter_reset"  # type: ignore[union-attr]
    print(
        f"\n[lab restart] sysUpTime {first.uptime} -> {before.uptime} (+{elapsed:.1f} s);"
        f" after restart {after.uptime}; ifHCInOctets.524 {before.octets} -> {after.octets};"
        f" rate_pair: {gap.reason}"
    )

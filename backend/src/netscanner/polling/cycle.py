# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""One polling cycle (add-interface-polling D3 to D7; interface-polling spec).

``create_cycle`` freezes the parameters of a cycle when it is created: the
current allowed and excluded ranges, the active credential's identifier,
the limits, and for each device its target address and the selected
interfaces with their selection, width, speed, type and speed query.
``execute_cycle`` runs a claimed cycle and closes it.

Each device is polled with GET requests only. A request holds
``sysUpTime.0`` and the eight objects of up to ``(max_varbinds − 1) / 8``
interfaces of that device and of one counter width. An interface whose
selection has no width yet is asked for the 64-bit set; if both 64-bit
octet counters answer ``noSuchObject`` or ``noSuchInstance``, the same cycle
asks the 32-bit set for it, and the width that answered is saved with a
conditional update on the frozen selection id. A request answered with
``tooBig`` is split in two and each half is sent again, down to one
interface. Every request reserves its datagrams from the cycle's budget
before it is sent, and the client checks the target against the frozen
scope before every datagram; when the budget does not cover a request, it
and every interface still pending are recorded as ``limit_reached`` and the
cycle completes. No response, an error status and the budget never produce
a sample.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Iterable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Protocol

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from netscanner.credential_store import CredentialUnreadable, credential_version
from netscanner.polling.rates import is_agent_restart
from netscanner.scope import AuthorizedTarget, Rejection, ScopeError, ScopePolicy
from netscanner.snmp import BudgetPool, GetResult, ScopeViolation, SnmpClient
from netscanner.snmp.results import SnmpException
from netscanner.store.polling import SampleRow, sample_status
from netscanner.store.registry import Outcome
from netscanner.store.runs import PolledDevice, PolledInterface, PollingLimits, PollingParameters
from netscanner.store.service import Store

log = logging.getLogger("netscanner.polling")

Oid = tuple[int, ...]
SYS_UPTIME: Oid = (1, 3, 6, 1, 2, 1, 1, 3, 0)
IF_TABLE: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1)
IF_X_TABLE: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1)
# Eight objects per interface, in request order (D3).
OCTETS = {
    64: {"in_octets": (*IF_X_TABLE, 6), "out_octets": (*IF_X_TABLE, 10)},
    32: {"in_octets": (*IF_TABLE, 10), "out_octets": (*IF_TABLE, 16)},
}
COMMON = {
    "in_errors": (*IF_TABLE, 14),
    "out_errors": (*IF_TABLE, 20),
    "in_discards": (*IF_TABLE, 13),
    "out_discards": (*IF_TABLE, 19),
    "oper_status": (*IF_TABLE, 8),
    "discontinuity_time": (*IF_X_TABLE, 19),
}
OBJECTS_PER_INTERFACE = 8
QUERY_NAMES = {64: "NETSCANNER::ifCounters64", 32: "NETSCANNER::ifCounters32"}
SNMP_VERSIONS = {"v2c": "2c", "v3": "3"}
MISSING = (SnmpException.NO_SUCH_OBJECT, SnmpException.NO_SUCH_INSTANCE)
TOO_BIG = "error_status:tooBig"
# Failures that end the cycle instead of one device: the database, the scope
# and the credential. Cancellation is not an Exception and always propagates.
FATAL = (CredentialUnreadable, ScopeViolation, SQLAlchemyError)


class CredentialCheck(Protocol):
    async def usable(self, credential_id: int | None) -> bool: ...


class CycleFailed(Exception):
    def __init__(self, category: str) -> None:
        super().__init__(category)
        self.category = category


def batch_size(max_varbinds: int) -> int:
    """Interfaces per request: ``sysUpTime.0`` plus eight objects each (D3)."""
    return (max_varbinds - 1) // OBJECTS_PER_INTERFACE


def objects(width: int) -> dict[str, Oid]:
    return {**OCTETS[width], **COMMON}


def request_oids(width: int, batch: Iterable[PolledInterface]) -> list[Oid]:
    oids = [SYS_UPTIME]
    for interface in batch:
        oids += [(*base, interface.if_index) for base in objects(width).values()]
    return oids


def batches(interfaces: list[PolledInterface], size: int) -> list[list[PolledInterface]]:
    return [interfaces[i : i + size] for i in range(0, len(interfaces), size)]


# --- Creating a cycle -------------------------------------------------------------------------


async def create_cycle(store: Store, limits: PollingLimits, *, claim: bool = False) -> int | None:
    """Freeze current parameters and optionally claim the run in the same transaction."""
    targets = await store.polling_targets()
    if not targets:
        return None
    scope = await store.polling_scope()
    params = PollingParameters(
        allowed_ranges=scope["allowed_ranges"],
        exclusions=scope["exclusions"],
        credential_id=scope["credential_id"],
        limits=limits,
        devices=targets,
    )
    if claim:
        return await store.create_running_polling_run(params)
    return await store.create_run("polling", params)


# --- Running a cycle ----------------------------------------------------------------------------


async def execute_cycle(
    store: Store,
    client: SnmpClient,
    credentials: CredentialCheck,
    run_id: int,
    schedule: dict[str, Any] | None = None,
) -> str:
    """Run a started polling run and close it; return its final status.

    ``schedule`` (overrun, late_by_s, consecutive_overruns) comes from the
    collector's polling loop (D2) and is kept in the summary.
    """
    cycle: Cycle | None = None
    try:
        params = await store.polling_parameters(run_id)
        try:
            policy = ScopePolicy.build(
                params.allowed_ranges, params.exclusions, params.credential_id
            )
        except ScopeError as exc:
            raise CycleFailed(exc.category) from None
        if params.limits is None:
            raise CycleFailed("limits_not_allowed")
        if not await credentials.usable(params.credential_id):
            raise CycleFailed("credential_unreadable")
        async with store.engine.connect() as conn:
            version = await credential_version(conn, params.credential_id)
        if version is None:
            raise CycleFailed("credential_unreadable")
        cycle = Cycle(store, client, run_id, params, policy, version)
        await cycle.run()
    except CycleFailed as failed:
        return await _close(store, run_id, "failed", failed.category, cycle, schedule)
    except CredentialUnreadable:
        return await _close(store, run_id, "failed", "credential_unreadable", cycle, schedule)
    except SQLAlchemyError:
        log.warning("polling run %s failed (database_error)", run_id)
        return await _close(store, run_id, "failed", "database_error", cycle, schedule)
    except Exception as exc:
        log.warning("polling run %s failed (%s)", run_id, type(exc).__name__)
        return await _close(store, run_id, "failed", "internal_error", cycle, schedule)
    return await _close(store, run_id, "completed", None, cycle, schedule)


async def _close(
    store: Store,
    run_id: int,
    status: str,
    category: str | None,
    cycle: Cycle | None,
    schedule: dict[str, Any] | None,
) -> str:
    summary = cycle.summary() if cycle is not None else None
    if schedule is not None:
        summary = {**(summary or {}), **schedule}
    await store.finish_run(run_id, status, error_category=category, summary=summary)  # type: ignore[arg-type]
    return status


@dataclass
class _Device:
    """What one device's queries left: per query outcome, sampled and skipped interfaces."""

    outcomes: dict[str, int] = field(default_factory=dict)


class Cycle:
    def __init__(
        self,
        store: Store,
        client: SnmpClient,
        run_id: int,
        params: PollingParameters,
        policy: ScopePolicy,
        credential_version: str,
    ) -> None:
        assert params.limits is not None  # checked by execute_cycle  # noqa: S101
        self.store = store
        self.client = client
        self.run_id = run_id
        self.params = params
        self.policy = policy
        self.snmp_version = SNMP_VERSIONS.get(credential_version, credential_version)
        self.per_request = batch_size(params.limits.max_varbinds)
        self.pool = BudgetPool(params.limits.max_datagrams)
        self.reported_datagrams = 0
        self.devices: dict[int, _Device] = {}
        self.samples: dict[str, int] = {}  # status -> count
        self.not_sampled: dict[str, int] = {}  # reason -> interfaces
        self.limits_reached: list[str] = []
        self.started = time.monotonic()
        # Interfaces already counted as sampled or not sampled, per reason.
        self._accounted: set[int] = set()
        # Device id -> the stage it is in, for an unexpected exception (D6).
        self._stage: dict[int, str] = {}
        self.device_errors: list[dict[str, Any]] = []
        # Batches that got no answer, and batches not sent because of it (D3).
        self.no_response_batches = {"not_answered": 0, "skipped": 0}
        # Devices whose restart rule was already checked in this cycle (D9).
        self._restart_checked: set[int] = set()
        self.restarts_detected = 0

    # --- summary ----------------------------------------------------------------

    def summary(self) -> dict[str, Any]:
        return {
            "devices": [
                {"device_id": device_id, "query_outcomes": dict(d.outcomes)}
                for device_id, d in sorted(self.devices.items())
            ],
            "interfaces_selected": len(self.params.interface_ids()),
            "interfaces_sampled": sum(self.samples.values()),
            "samples_by_status": dict(self.samples),
            "interfaces_not_sampled": dict(self.not_sampled),
            "no_response_batches": dict(self.no_response_batches),
            "device_errors": [dict(e) for e in self.device_errors],
            "restarts_detected": self.restarts_detected,
            "limits_reached": list(self.limits_reached),
            "reported_datagrams": self.reported_datagrams,
            "budget_consumed": self.pool.consumed,
            "duration_s": round(time.monotonic() - self.started, 3),
        }

    def _skip(self, interfaces: Iterable[PolledInterface], reason: str) -> None:
        ids = [i.interface_id for i in interfaces]
        self._accounted.update(ids)
        if ids:
            self.not_sampled[reason] = self.not_sampled.get(reason, 0) + len(ids)

    # --- run --------------------------------------------------------------------

    async def run(self) -> None:
        await _all(self._isolated(d) for d in self.params.devices)

    async def _isolated(self, device: PolledDevice) -> None:
        """One device; an unexpected exception stops that device only (D6).

        Its interfaces not yet counted get ``internal_error``; the summary keeps
        the device, the stage and the exception's class name, never its message.
        Every store call has its own transaction, so a failure leaves none open
        and the other devices keep storing. Database, scope and credential
        failures, and cancellation, are not caught here.
        """
        try:
            await self._device(device)
        except FATAL:
            raise
        except Exception as exc:
            stage = self._stage.get(device.device_id, "start")
            pending = [i for i in device.interfaces if i.interface_id not in self._accounted]
            self._skip(pending, "internal_error")
            self.device_errors.append(
                {"device_id": device.device_id, "stage": stage, "exception": type(exc).__name__}
            )
            log.warning(
                "polling run %s: device %s stopped at %s (%s)",
                self.run_id,
                device.device_id,
                stage,
                type(exc).__name__,
            )

    async def _device(self, device: PolledDevice) -> None:
        if device.target_address is None:
            self._skip(device.interfaces, "no_management_address")
            return
        decision = self.policy.authorize(str(device.target_address))
        if isinstance(decision, Rejection):
            self._skip(device.interfaces, decision.reason)
            return
        self.devices[device.device_id] = _Device()
        by_width: dict[int, list[PolledInterface]] = {64: [], 32: []}
        for interface in device.interfaces:
            by_width[interface.counter_width or 64].append(interface)
        queue = [
            (width, batch)
            for width in (64, 32)
            for batch in batches(by_width[width], self.per_request)
        ]
        while queue:
            width, batch = queue.pop(0)
            done = await self._request(device, decision, width, batch)
            if done.kind == "limit":
                self._limit()
                self._skip([i for _, b in [(width, batch), *queue] for i in b], "limit_reached")
                return
            if done.kind == "no_response":
                # The device did not answer: its other batches are not sent this cycle (D3).
                self.no_response_batches["not_answered"] += 1
                self.no_response_batches["skipped"] += len(queue)
                self._skip([i for _, b in [(width, batch), *queue] for i in b], "no_response")
                return
            if done.kind == "too_big":
                if len(batch) == 1:
                    self._skip(batch, "error")
                else:
                    half = len(batch) // 2
                    queue[:0] = [(width, batch[:half]), (width, batch[half:])]
                continue
            if done.kind == "error":
                self._skip(batch, "error")
                continue
            if done.fallback:
                queue[:0] = [(32, b) for b in batches(done.fallback, self.per_request)]

    def _limit(self) -> None:
        if "max_datagrams" not in self.limits_reached:
            self.limits_reached.append("max_datagrams")

    # --- one request -------------------------------------------------------------

    async def _request(
        self,
        device: PolledDevice,
        target: AuthorizedTarget,
        width: int,
        batch: list[PolledInterface],
    ) -> _Done:
        stage = self._stage
        stage[device.device_id] = "request"
        result = await self.client.get(target, request_oids(width, batch), budget=self.pool)
        self.reported_datagrams += result.request_count
        if not result.sent:
            return _Done("limit")
        outcomes = self.devices[device.device_id].outcomes
        outcome = str(result.outcome)
        outcomes[outcome] = outcomes.get(outcome, 0) + 1
        if result.outcome is Outcome.NO_RESPONSE:
            await self._record(device, width, result, rows=0)
            return _Done("no_response")
        if result.outcome is not Outcome.OK:
            await self._record(device, width, result, rows=0)
            return _Done("too_big" if result.error_category == TOO_BIG else "error")

        stage[device.device_id] = "parse"
        sampled_at = result.started_at + timedelta(milliseconds=result.duration_ms)  # type: ignore[operator]
        uptime = result.values.get(SYS_UPTIME)
        rows: list[dict[str, Any]] = []
        fallback: list[PolledInterface] = []
        for interface in batch:
            values = {
                name: result.values.get((*base, interface.if_index))
                for name, base in objects(width).items()
            }
            octets_missing = all(
                result.indicators.get((*OCTETS[64][name], interface.if_index)) in MISSING
                for name in ("in_octets", "out_octets")
            )
            if width == 64 and interface.counter_width is None and octets_missing:
                fallback.append(interface)  # asked again with the 32-bit set (D3)
                continue
            rows.append(
                {
                    "interface_id": interface.interface_id,
                    "selection_id": interface.selection_id,
                    "sampled_at": sampled_at,
                    "sys_uptime": uptime,
                    "counter_width": width,
                    **values,
                    "speed_bps": interface.speed_bps,
                    "if_type": interface.if_type,
                    "speed_query_id": interface.speed_query_id,
                    "status": sample_status(values),
                }
            )
        stage[device.device_id] = "record_query"
        query_id = await self._record(device, width, result, rows=len(rows))
        stage[device.device_id] = "store_samples"
        await self.store.store_samples(query_id, self.run_id, device.device_id, rows)
        stage[device.device_id] = "restart"
        if uptime is not None and rows and device.device_id not in self._restart_checked:
            self._restart_checked.add(device.device_id)
            await self._check_restart(device.device_id, sampled_at, uptime, query_id)
        stage[device.device_id] = "counter_width"
        by_interface = {i.interface_id: i for i in batch}
        for row in rows:
            interface = by_interface[row["interface_id"]]
            try:
                SampleRow.model_validate(row)
            except ValidationError:
                self._skip([interface], "rejected")
                continue
            self.samples[row["status"]] = self.samples.get(row["status"], 0) + 1
            self._accounted.add(interface.interface_id)
            if row["status"] != "not_available" and interface.counter_width is None:
                # Saved once, only on the frozen selection if still active (D3).
                await self.store.set_counter_width(interface.selection_id, width)
        return _Done("ok", fallback)

    async def _check_restart(
        self, device_id: int, sampled_at: Any, uptime: int, query_id: int
    ) -> None:
        """Record an agent restart against the device's previous sample (D9)."""
        previous = await self.store.previous_uptime(device_id, self.run_id)
        if previous is None:
            return
        previous_at, previous_uptime = previous
        dt = (sampled_at - previous_at).total_seconds()
        if is_agent_restart(previous_uptime, uptime, dt):
            await self.store.record_restart(device_id, sampled_at, self.run_id, query_id)
            self.restarts_detected += 1

    async def _record(self, device: PolledDevice, width: int, result: GetResult, rows: int) -> int:
        record: dict[str, Any] = {
            "run_id": self.run_id,
            "target_address": str(device.target_address),
            "device_id": device.device_id,
            "mib_object": QUERY_NAMES[width],
            "operation": "get",
            "snmp_version": self.snmp_version,
            "outcome": str(result.outcome),
            "row_count": rows,
            "request_count": result.request_count,
            "started_at": result.started_at,
            "duration_ms": result.duration_ms,
        }
        if result.outcome is Outcome.ERROR:
            record["error_category"] = result.error_category
        return await self.store.record_query(record)


@dataclass(frozen=True)
class _Done:
    kind: str  # ok, limit, no_response, too_big, error
    fallback: list[PolledInterface] = field(default_factory=list)


async def _all(calls: Iterable[Awaitable[Any]]) -> list[Any]:
    """Devices concurrently; the first fatal failure cancels the others and is raised."""
    try:
        async with asyncio.TaskGroup() as group:
            tasks = [group.create_task(call) for call in calls]  # type: ignore[arg-type]
    except BaseExceptionGroup as failed:
        raise failed.exceptions[0] from None
    return [task.result() for task in tasks]

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The persistence layer's entry point: one transaction per call.

The collector and the API use :class:`Store`; the functions it wraps live in
the ``runs``, ``identity``, ``observations``, ``reading`` and ``evaluation``
modules.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Any, Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.store import (
    configuration,
    evaluation,
    host_data,
    identity,
    monitoring,
    observations,
    polling,
    reading,
    runs,
)
from netscanner.store.identity import Chassis, Resolution
from netscanner.store.models import devices
from netscanner.store.observations import OBSERVATION_LOCK, StoreResult
from netscanner.store.reading import DeviceSummary, DeviceView, RecordView
from netscanner.store.runs import QueryRecord, ReachedVia, RunKind, RunParameters, SkipReason

Address = str | IPv4Address | IPv6Address


def utcnow() -> datetime:
    return datetime.now(UTC)


class Store:
    def __init__(
        self,
        engine: AsyncEngine,
        *,
        stale_after: timedelta = timedelta(days=7),
        host_retention: timedelta = evaluation.DEFAULT_HOST_RETENTION,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.engine = engine
        self.stale_after = stale_after
        # NETSCANNER_HOST_RETENTION: what an evaluation snapshot may still
        # copy, and what the retention keeps (add-host-location D9).
        self.host_retention = host_retention
        self.clock = clock

    @classmethod
    def from_settings(cls, engine: AsyncEngine, settings: Settings) -> Store:
        return cls(engine, stale_after=settings.stale_after, host_retention=settings.host_retention)

    # --- Runs and queries ---------------------------------------------------

    async def create_run(
        self, kind: RunKind, parameters: RunParameters | runs.PollingParameters | dict
    ) -> int:
        async with self.engine.begin() as conn:
            return await runs.create_run(conn, kind, parameters, self.clock())

    async def start_run(self, run_id: int) -> None:
        async with self.engine.begin() as conn:
            await runs.start_run(conn, run_id, self.clock())

    async def create_running_polling_run(self, parameters: runs.PollingParameters) -> int:
        """Create and claim this cycle together, so it cannot be left pending."""
        async with self.engine.begin() as conn:
            now = self.clock()
            run_id = await runs.create_run(conn, "polling", parameters, now)
            await runs.start_run(conn, run_id, now)
            return run_id

    async def claim_pending_run(self, kinds: tuple[str, ...] = ("discovery",)) -> int | None:
        """Start the oldest pending run of ``kinds``, skipping runs locked by others."""
        async with self.engine.begin() as conn:
            return await runs.claim_pending_run(conn, self.clock(), kinds)

    async def finish_run(
        self,
        run_id: int,
        status: Literal["completed", "failed"] = "completed",
        *,
        error_category: str | None = None,
        summary: dict | None = None,
        host_locations: evaluation.HostLocations | None = None,
    ) -> None:
        """Close a run; build its evaluation snapshot if it requested one (design D11).

        ``host_locations`` computes the snapshot's host locations through the
        same connection (add-host-location D13); without it the list is empty.
        """
        async with self.engine.connect() as conn:
            wants_snapshot = await runs.wants_snapshot(conn, run_id)
        if not wants_snapshot:
            async with self.engine.begin() as conn:
                await runs.close_run(conn, run_id, status, self.clock(), error_category, summary)
            return
        async with self.engine.connect() as conn:
            # The exclusive lock is taken before the REPEATABLE READ transaction
            # starts, so its snapshot includes every write that held the shared
            # lock; new observation writes wait until the snapshot is stored.
            await conn.execution_options(isolation_level="AUTOCOMMIT")
            await conn.execute(select(func.pg_advisory_lock(OBSERVATION_LOCK)))
            await conn.commit()
            try:
                await conn.execution_options(isolation_level="REPEATABLE READ")
                async with conn.begin():
                    now = self.clock()
                    await runs.close_run(conn, run_id, status, now, error_category, summary)
                    await evaluation.store_snapshot(
                        conn, run_id, now, host_locations, self.host_retention
                    )
            finally:
                await conn.execution_options(isolation_level="AUTOCOMMIT")
                await conn.execute(select(func.pg_advisory_unlock(OBSERVATION_LOCK)))
                await conn.commit()

    async def mark_interrupted_runs(self) -> list[int]:
        async with self.engine.begin() as conn:
            return await runs.mark_interrupted_runs(conn, self.clock())

    async def record_query(
        self, record: QueryRecord | dict, error: BaseException | None = None
    ) -> int:
        async with self.engine.begin() as conn:
            return await runs.record_query(conn, record, error)

    async def record_run_device(
        self,
        run_id: int,
        target_address: Address,
        reached_via: ReachedVia,
        depth: int,
        *,
        first_query_id: int | None = None,
        answered: bool = False,
        device_id: int | None = None,
        skip_reason: SkipReason | None = None,
        found_from_device_id: int | None = None,
    ) -> int:
        async with self.engine.begin() as conn:
            return await runs.record_run_device(
                conn,
                run_id,
                target_address,
                reached_via,
                depth,
                first_query_id=first_query_id,
                answered=answered,
                device_id=device_id,
                skip_reason=skip_reason,
                found_from_device_id=found_from_device_id,
            )

    async def assign_device(self, run_id: int, target_address: Address, device_id: int) -> None:
        async with self.engine.begin() as conn:
            await runs.assign_device(conn, run_id, target_address, device_id)

    async def record_fdb_attempt(
        self,
        run_id: int,
        device_id: int,
        status: str,
        *,
        query_id: int | None = None,
        detail: str | None = None,
    ) -> None:
        async with self.engine.begin() as conn:
            await runs.record_fdb_attempt(
                conn, run_id, device_id, status, query_id=query_id, detail=detail, now=self.clock()
            )

    async def device_for_address(self, address: Address | str) -> int | None:
        async with self.engine.connect() as conn:
            return await runs.device_for_address(conn, address)

    # --- Observations -------------------------------------------------------

    async def resolve_device(
        self, query_id: int, *, chassis: Chassis | None = None, sys_object_id: str | None = None
    ) -> Resolution:
        async with self.engine.begin() as conn:
            return await identity.resolve_device(
                conn, query_id, chassis=chassis, sys_object_id=sys_object_id, now=self.clock()
            )

    async def _rows(
        self,
        fn: Callable[..., Awaitable[StoreResult]],
        query_id: int,
        device_id: int,
        rows: Any,
    ) -> StoreResult:
        async with self.engine.begin() as conn:
            return await fn(conn, query_id, device_id, rows)

    async def store_system(self, query_id: int, device_id: int, row: dict) -> StoreResult:
        return await self._rows(observations.store_system, query_id, device_id, row)

    async def store_model(self, query_id: int, device_id: int, row: dict) -> StoreResult:
        return await self._rows(observations.store_model, query_id, device_id, row)

    async def infer_model_from_sysdescr(self, device_id: int) -> bool:
        async with self.engine.begin() as conn:
            return await observations.infer_model_from_sysdescr(conn, device_id)

    async def store_addresses(self, query_id: int, device_id: int, rows: list[dict]) -> StoreResult:
        return await self._rows(observations.store_addresses, query_id, device_id, rows)

    async def store_if_table(self, query_id: int, device_id: int, rows: list[dict]) -> StoreResult:
        return await self._rows(observations.store_if_table, query_id, device_id, rows)

    async def store_if_xtable(self, query_id: int, device_id: int, rows: list[dict]) -> StoreResult:
        return await self._rows(observations.store_if_xtable, query_id, device_id, rows)

    async def store_neighbors(self, query_id: int, device_id: int, rows: list[dict]) -> StoreResult:
        return await self._rows(observations.store_neighbors, query_id, device_id, rows)

    async def store_neighbor_man_addresses(
        self,
        query_id: int,
        device_id: int,
        rows: list[dict],
        entries_query_id: int | None = None,
    ) -> StoreResult:
        async with self.engine.begin() as conn:
            return await observations.store_neighbor_man_addresses(
                conn, query_id, device_id, rows, entries_query_id
            )

    async def map_local_ports(self, query_id: int, device_id: int, rows: list[dict]) -> StoreResult:
        return await self._rows(observations.map_local_ports, query_id, device_id, rows)

    async def store_ip_mac(self, query_id: int, device_id: int, rows: list[dict]) -> StoreResult:
        return await self._rows(observations.store_ip_mac, query_id, device_id, rows)

    async def store_fdb(
        self,
        query_id: int,
        device_id: int,
        rows: list[dict],
        *,
        bridge_port_query: int,
        bridge_port_rows: list[dict],
        vlan_query: int | None = None,
        vlan_rows: list[dict] | None = None,
        stack_query: int | None = None,
        stack_rows: list[dict] | None = None,
    ) -> StoreResult:
        async with self.engine.begin() as conn:
            return await observations.store_fdb(
                conn,
                query_id,
                device_id,
                rows,
                bridge_port_query=bridge_port_query,
                bridge_port_rows=bridge_port_rows,
                vlan_query=vlan_query,
                vlan_rows=vlan_rows or [],
                stack_query=stack_query,
                stack_rows=stack_rows or [],
            )

    async def store_aggregate_members(
        self, query_id: int, device_id: int, rows: list[dict]
    ) -> StoreResult:
        return await self._rows(observations.store_aggregate_members, query_id, device_id, rows)

    # --- Reading and evaluation ---------------------------------------------

    async def _read(self, fn: Callable[..., Awaitable[Any]], device_id: int) -> Any:
        async with self.engine.connect() as conn:
            return await fn(conn, device_id, self.clock(), self.stale_after)

    async def read_device(self, device_id: int) -> DeviceView:
        return await self._read(reading.read_device, device_id)

    async def read_interfaces(self, device_id: int) -> list[RecordView]:
        return await self._read(reading.read_interfaces, device_id)

    async def read_addresses(self, device_id: int) -> list[RecordView]:
        return await self._read(reading.read_addresses, device_id)

    async def read_neighbors(self, device_id: int) -> list[RecordView]:
        return await self._read(reading.read_neighbors, device_id)

    async def read_ip_mac(self, device_id: int) -> list[RecordView]:
        return await self._read(reading.read_ip_mac, device_id)

    async def list_devices(self, limit: int, offset: int) -> tuple[int, list[DeviceSummary]]:
        async with self.engine.connect() as conn:
            return await reading.list_devices(conn, limit, offset, self.clock(), self.stale_after)

    async def device_exists(self, device_id: int) -> bool:
        async with self.engine.connect() as conn:
            found = await conn.scalar(select(devices.c.id).where(devices.c.id == device_id))
        return found is not None

    async def list_runs(
        self, limit: int, offset: int, kind: RunKind | None = None
    ) -> tuple[int, list[dict[str, Any]]]:
        async with self.engine.connect() as conn:
            return await runs.list_runs(conn, limit, offset, kind)

    async def get_run(self, run_id: int) -> dict[str, Any] | None:
        async with self.engine.connect() as conn:
            return await runs.get_run(conn, run_id)

    async def count_queries(self, run_id: int) -> int:
        async with self.engine.connect() as conn:
            return await runs.count_queries(conn, run_id)

    # --- Interface polling (add-interface-polling) ----------------------------

    async def set_monitoring(
        self, interface_id: int, monitored: bool, limit: int
    ) -> monitoring.SelectionResult:
        async with self.engine.begin() as conn:
            return await monitoring.set_monitoring(conn, interface_id, monitored, limit, self.clock)

    async def polling_targets(self) -> list[runs.PolledDevice]:
        async with self.engine.connect() as conn:
            return await polling.polling_targets(conn)

    async def polling_scope(self) -> dict[str, Any]:
        async with self.engine.connect() as conn:
            return await polling.current_scope(conn)

    async def polling_parameters(self, run_id: int) -> runs.PollingParameters:
        async with self.engine.connect() as conn:
            return await runs.polling_parameters(conn, run_id)

    async def store_samples(
        self, query_id: int, run_id: int, device_id: int, rows: list[dict[str, Any]]
    ) -> StoreResult:
        async with self.engine.begin() as conn:
            return await polling.store_samples(conn, query_id, run_id, device_id, rows)

    async def set_counter_width(self, selection_id: int, width: int) -> bool:
        async with self.engine.begin() as conn:
            return await polling.set_counter_width(conn, selection_id, width)

    async def previous_uptime(self, device_id: int, run_id: int) -> tuple[datetime, int] | None:
        async with self.engine.connect() as conn:
            return await polling.previous_uptime(conn, device_id, run_id)

    async def record_restart(
        self, device_id: int, detected_at: datetime, run_id: int, query_id: int
    ) -> int:
        async with self.engine.begin() as conn:
            return await polling.record_restart(conn, device_id, detected_at, run_id, query_id)

    async def check_restarts(self, run_id: int) -> list[int]:
        async with self.engine.begin() as conn:
            return await polling.check_restarts(conn, run_id, self.clock())

    async def device_restarts(self, device_id: int) -> list[dict[str, Any]]:
        async with self.engine.connect() as conn:
            return await polling.device_restarts(conn, device_id)

    async def interface_samples(
        self, interface_id: int, since: datetime, until: datetime
    ) -> list[dict[str, Any]]:
        async with self.engine.connect() as conn:
            return await polling.interface_samples_of(conn, interface_id, since, until)

    async def consecutive_overruns(self) -> int:
        async with self.engine.connect() as conn:
            return await polling.consecutive_overruns(conn)

    async def apply_retention(self, retention: timedelta, batch: int = 1000) -> dict[str, int]:
        async with self.engine.begin() as conn:
            return await polling.apply_retention(conn, self.clock(), retention, batch)

    async def apply_host_retention(self, retention: timedelta, batch: int = 1000) -> dict[str, int]:
        """End-host data retention (add-host-location D9); counts only."""
        async with self.engine.begin() as conn:
            return await host_data.apply_host_retention(conn, self.clock(), retention, batch)

    # --- Settings -----------------------------------------------------------

    async def read_discovery_settings(self) -> dict[str, Any]:
        async with self.engine.connect() as conn:
            return await configuration.read_discovery_settings(conn)

    async def save_discovery_settings(self, values: dict[str, Any]) -> None:
        async with self.engine.begin() as conn:
            await configuration.save_discovery_settings(conn, values, self.clock())

    async def run_report(self, run_id: int) -> dict:
        async with self.engine.connect() as conn:
            return await evaluation.run_report(conn, run_id)

    async def get_snapshot(self, run_id: int) -> dict:
        async with self.engine.connect() as conn:
            return await evaluation.get_snapshot(conn, run_id)

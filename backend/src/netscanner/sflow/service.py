# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The flow receiver service (add-sflow-analysis D1, D3, D8; add-netflow-v5-input D1).

One asyncio UDP endpoint per port of ``NETSCANNER_SFLOW_PORTS`` and of
``NETSCANNER_NETFLOW_PORTS``. Each datagram is classified by its header, never
by its port, accepted or dropped (``acceptance``), decoded and added to the
current interval: sFlow through ``aggregate``, NetFlow v5 through
``netscanner.netflow.records``. Once a second the loop closes an interval that
ended, stores the closed intervals (each agent's records and the drop counts
in one transaction), refreshes the agent map every 60 seconds, applies
retention every hour and touches the heartbeat file.

While the database is unavailable, closed intervals wait in memory; beyond
``PENDING_INTERVALS`` the oldest is discarded and counted with the reason
``store_unavailable``. The service sends nothing to the network, needs no
credential and imports neither the SNMP client nor the credential store.
Nothing of a dropped datagram is stored or logged: warnings carry counts.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import logging
import time
from collections import Counter, deque
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncEngine

from netscanner.core.config import Settings
from netscanner.core.db import classify_db_error, create_engine
from netscanner.netflow import decode as netflow_decode
from netscanner.netflow.attribution import Assignment, ExporterMap, default_gateways
from netscanner.netflow.records import add_datagram
from netscanner.netflow.sequence import SequenceTracker
from netscanner.sflow import aggregate
from netscanner.sflow.acceptance import (
    AcceptedNetFlow,
    Acceptor,
    Dropped,
    build_agent_map,
    canonical,
)
from netscanner.sflow.aggregate import Aggregator, Flushed
from netscanner.sflow.decode import Address, DecodeError, decode
from netscanner.store import configuration, traffic

log = logging.getLogger("netscanner.sflow")

TICK = 1.0  # seconds between two passes of the loop
AGENT_REFRESH = 60.0  # seconds (D3)
RETENTION_EVERY = 3600.0  # seconds (D8)
RETRY_AFTER_FAILURE = 10.0  # seconds before storing or refreshing again
PENDING_INTERVALS = 12  # closed intervals kept while the database is unavailable
WARN_EVERY = 60.0  # seconds between two warnings of the same drop reason
LISTEN_HOST = "0.0.0.0"  # noqa: S104 - inside the container; Compose decides what is published
ROUTE_TABLE = Path("/proc/net/route")  # the container's default gateways (D5)


def utcnow() -> datetime:
    return datetime.now(UTC)


def _ports(ports: tuple[int, ...]) -> str:
    return str(ports[0]) if len(ports) == 1 else f"{ports[0]}-{ports[-1]}"


def listening_line(settings: Settings, host: str = LISTEN_HOST) -> str:
    """What the receiver listens on, without any host address (add-netflow-v5-input D16).

    The host address the ports are published on is set by Compose from
    NETSCANNER_SFLOW_BIND_ADDRESS and is not known inside the container.
    """
    return (
        f"flow receiver listening inside the container on {host}, UDP ports"
        f" sflow={_ports(settings.sflow_port_list)} netflow={_ports(settings.netflow_port_list)};"
        " host publishing is set by Compose (NETSCANNER_SFLOW_BIND_ADDRESS) and is not visible here"
    )


class _Endpoint(asyncio.DatagramProtocol):
    def __init__(self, service: SflowService, port: int) -> None:
        self.service = service
        self.port = port

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.service.receive(data, addr[0] if addr else None, self.port)

    def error_received(self, exc: Exception) -> None:
        log.debug("socket error (%s)", type(exc).__name__)


class SflowService:
    def __init__(
        self,
        settings: Settings,
        engine: AsyncEngine,
        *,
        clock: Callable[[], float] = time.monotonic,
        wall: Callable[[], datetime] = utcnow,
    ) -> None:
        self.settings = settings
        self.engine = engine
        self.clock = clock
        self.wall = wall
        self.acceptor = Acceptor(
            max_bytes=settings.sflow_max_datagram_bytes,
            max_rate=settings.sflow_max_rate,
            max_rate_per_agent=settings.sflow_max_rate_per_agent,
            now=clock(),
        )
        self.aggregator = Aggregator(settings.sflow_interval, settings.sflow_top_n, wall())
        self.sequences = SequenceTracker()
        self.route_table = ROUTE_TABLE
        self.pending: deque[Flushed] = deque()
        self.discarded = 0  # closed intervals lost beyond PENDING_INTERVALS, not yet counted
        self.warned_at: dict[str, float] = {}
        self.unwarned: Counter[str] = Counter()
        self.agents_loaded = False
        self.next_refresh = 0.0
        self.next_store = 0.0
        self.next_retention = 0.0

    # --- datagrams ------------------------------------------------------------

    def receive(self, data: bytes, source: str | None, port: int | None = None) -> None:
        """Handle one datagram; never raises, never keeps a byte of a dropped one."""
        try:
            self._receive(data, source, port)
        except Exception as exc:  # a bug must not stop the reception
            log.warning("datagram not processed (%s)", type(exc).__name__)

    def _receive(self, data: bytes, source: str | None, port: int | None) -> None:
        now = self.wall()
        self.close_interval(now)
        sender = _address(source)
        decision = self.acceptor.decide(data, self.clock(), port=port, source=sender)
        if isinstance(decision, Dropped):
            self._drop(decision.reason, decision.protocol, decision.port)
            return
        if isinstance(decision, AcceptedNetFlow):
            flows = netflow_decode.decode(data)
            if isinstance(flows, DecodeError):
                self._drop("malformed", "netflow/5", decision.port)
                return
            add_datagram(
                self.aggregator,
                self.sequences,
                flows,
                device_id=decision.device_id,
                exporter=decision.exporter,
                port=decision.port,
                method=decision.method,
                evidence=decision.evidence,
                received_at=now,
                source=sender,
                active_timeout_seconds=self.settings.netflow_active_timeout,
                key_limit=aggregate.KEY_LIMIT,
            )
            return
        datagram = decode(data)
        if isinstance(datagram, DecodeError):
            self._drop("malformed")
            return
        self.aggregator.add(
            decision.device_id, datagram, now, sender, mismatch_port=decision.mismatch_port
        )

    def _drop(self, reason: str, protocol: str = "", port: int | None = None) -> None:
        self.aggregator.drop(reason, protocol, port)
        self.unwarned[reason] += 1
        now = self.clock()
        if now - self.warned_at.get(reason, -WARN_EVERY) >= WARN_EVERY:
            log.warning("sFlow datagrams dropped: %s (%s)", reason, self.unwarned.pop(reason))
            self.warned_at[reason] = now

    # --- intervals ------------------------------------------------------------

    def close_interval(self, now: datetime, *, force: bool = False) -> None:
        flushed = self.aggregator.rollover(now, force=force)
        if flushed is None:
            return
        self.pending.append(flushed)
        while len(self.pending) > PENDING_INTERVALS:
            self.pending.popleft()
            self.discarded += 1

    async def store_pending(self) -> int:
        """Store closed intervals, oldest first; how many were stored."""
        stored = 0
        while self.pending:
            flushed = self.pending[0]
            counts = dict(flushed.drops.counts)
            if self.discarded:
                key = ("store_unavailable", "")
                counts[key] = counts.get(key, 0) + self.discarded
            async with self.engine.begin() as conn:
                for record in flushed.records:
                    await traffic.store_interval(conn, record)
                await traffic.record_drops(
                    conn, flushed.drops.interval_start, flushed.drops.interval_seconds, counts
                )
            self.discarded = 0
            self.pending.popleft()
            stored += 1
        return stored

    # --- agents and retention ------------------------------------------------

    def _gateways(self) -> frozenset[Address]:
        try:
            return default_gateways(self.route_table.read_text(encoding="ascii"))
        except OSError:
            return frozenset()

    async def refresh_agents(self) -> None:
        """The agent map, and the NetFlow exporter map built on it (D3; D5)."""
        async with self.engine.connect() as conn:
            rows = await traffic.agent_address_rows(conn)
            scope = await configuration.read_discovery_settings(conn)
        agents = build_agent_map(rows, scope["allowed_ranges"], scope["exclusions"])
        s = self.settings
        self.acceptor.exporters = ExporterMap(
            [Assignment(r.start, r.stop - 1, a) for r, a in s.netflow_exporter_list],
            agents,
            rows,
            source_attribution=s.netflow_source_attribution,
            gateways=self._gateways(),
            untrusted=s.netflow_untrusted_list,
        )
        self.acceptor.map = agents
        self.agents_loaded = True

    async def apply_retention(self) -> dict[str, int]:
        async with self.engine.begin() as conn:
            return await traffic.apply_retention(conn, self.wall(), self.settings.sflow_retention)

    # --- loop -------------------------------------------------------------------

    async def _attempt(self, what: str, action: Callable[[], Awaitable[object]]) -> bool:
        try:
            await action()
        except Exception as exc:
            log.warning("%s failed: database unavailable (%s)", what, classify_db_error(exc))
            return False
        return True

    async def _retention(self) -> None:
        counts = await self.apply_retention()
        if any(counts.values()):
            log.info("sFlow retention: %s", counts)

    async def step(self) -> None:
        """One pass: close, refresh, store, retention. A failed task waits and retries;
        closed intervals stay in memory meanwhile."""
        now = self.clock()
        self.close_interval(self.wall())
        if now >= self.next_refresh:
            ok = await self._attempt("agent refresh", self.refresh_agents)
            self.next_refresh = now + (AGENT_REFRESH if ok else RETRY_AFTER_FAILURE)
        if self.pending and now >= self.next_store:
            if not await self._attempt("storing intervals", self.store_pending):
                self.next_store = now + RETRY_AFTER_FAILURE
        if now >= self.next_retention:
            ok = await self._attempt("retention", self._retention)
            self.next_retention = now + (RETENTION_EVERY if ok else RETRY_AFTER_FAILURE)

    async def run(self, stop: asyncio.Event, host: str = LISTEN_HOST) -> None:
        loop = asyncio.get_running_loop()
        transports = []
        try:
            for port in (*self.settings.sflow_port_list, *self.settings.netflow_port_list):
                transport, _ = await loop.create_datagram_endpoint(
                    lambda port=port: _Endpoint(self, port), local_addr=(host, port)
                )
                transports.append(transport)
            log.info("%s", listening_line(self.settings, host))
            while not stop.is_set():
                if self.settings.sflow_heartbeat_file is not None:
                    self.settings.sflow_heartbeat_file.touch()
                await self.step()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), timeout=TICK)
        finally:
            for transport in transports:
                transport.close()
            # Close the current interval and try once to keep what was received.
            self.close_interval(self.wall(), force=True)
            with contextlib.suppress(Exception):
                await self.store_pending()
            log.info("sFlow receiver stopped")


def _address(value: str | None) -> Address | None:
    if value is None:
        return None
    try:
        return canonical(ipaddress.ip_address(value.split("%")[0]))
    except ValueError:
        return None


async def run_sflow(
    settings: Settings, stop: asyncio.Event, *, engine: AsyncEngine | None = None
) -> None:
    engine = engine or create_engine(settings)
    try:
        await SflowService(settings, engine).run(stop)
    finally:
        await engine.dispose()

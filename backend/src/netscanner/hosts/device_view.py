# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Hosts per port of one device (add-host-location D11, RF-22).

Every port of the device with a present forwarding entry (D17), after the
``ifStackTable`` translation, including ports that only see managed MAC
addresses, with its role, the role's evidence and its end hosts (none on
such a port). An entry kept from an earlier complete walk while the latest
one did not answer is still present, so its host is listed, unconfirmed,
with its last seen time. The device's latest forwarding-table attempt and
the latest query of each table the location uses come with it, or ``None``
for a table never queried, as the neighbour view does.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import select

from netscanner.hosts.inventory import (
    Attempt,
    DevicePortEntries,
    Host,
    read_device_ports,
    read_hosts,
)
from netscanner.hosts.location import PortKey, Sighting
from netscanner.hosts.roles import PortRole
from netscanner.neighbors import TableState, latest_queries
from netscanner.store.models import fdb_attempts
from netscanner.store.service import Store

FORWARDING_TABLES = (
    "BRIDGE-MIB::dot1dBasePortTable",
    "IF-MIB::ifStackTable",
    "Q-BRIDGE-MIB::dot1qTpFdbTable",
    "BRIDGE-MIB::dot1dTpFdbTable",
    "Q-BRIDGE-MIB::dot1qVlanCurrentTable",
)


@dataclass(frozen=True)
class PortHost:
    mac: str
    kind: str  # the host's location kind
    addresses: tuple[str, ...]  # its current IP addresses
    vlans: tuple[int, ...]  # VLANs of its sightings on this port
    confirmed: bool  # seen on this port by the device's latest attempt
    last_seen_at: datetime


@dataclass(frozen=True)
class DevicePort:
    interface_id: int | None
    name: str | None
    bridge_ports: tuple[int, ...]
    entry_count: int  # present entries, managed MAC addresses included
    role: PortRole
    evidence: dict[str, Any]
    hosts: tuple[PortHost, ...]


@dataclass(frozen=True)
class DeviceHosts:
    device_id: int
    attempt: Attempt | None
    tables: dict[str, TableState | None]
    ports: tuple[DevicePort, ...]
    host_total: int  # hosts processed: every host with an entry on the device


def _port_host(host: Host, at_port: list[Sighting]) -> PortHost:
    return PortHost(
        mac=host.mac,
        kind=host.location.kind,
        addresses=tuple(sorted({a.address for a in host.addresses if a.source.present})),
        vlans=tuple(sorted({s.vlan_id for s in at_port if s.vlan_id is not None})),
        confirmed=any(s.confirmed for s in at_port),
        last_seen_at=max(s.last_seen_at for s in at_port),
    )


def _port(port: DevicePortEntries, found: list[tuple[Host, list[Sighting]]]) -> DevicePort:
    if port.interface_id is not None:
        anchor = ("interfaces", port.interface_id)
    else:
        anchor = ("fdb_entries", port.entry_ids[0])
    snapshot = {
        "device_id": port.key[0],
        "device": port.device_name,
        "port": port.name,
        "bridge_ports": list(port.bridge_ports),
        "entry_count": len(port.entry_ids),
    }
    return DevicePort(
        interface_id=port.interface_id,
        name=port.name,
        bridge_ports=port.bridge_ports,
        entry_count=len(port.entry_ids),
        role=port.role,
        evidence=port.role.evidence(anchor, snapshot),
        hosts=tuple(sorted((_port_host(h, s) for h, s in found), key=lambda p: p.mac)),
    )


async def device_hosts(store: Store, device_id: int) -> DeviceHosts:
    """From one consistent, read-only snapshot of the database; no SNMP query."""
    async with store.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        now = store.clock()
        ports = await read_device_ports(conn, now, store.stale_after, device_id)
        found = await read_hosts(conn, now, store.stale_after, device_id=device_id)
        row = (
            await conn.execute(
                select(
                    fdb_attempts.c.run_id,
                    fdb_attempts.c.status,
                    fdb_attempts.c.query_id,
                    fdb_attempts.c.detail,
                )
                .where(fdb_attempts.c.device_id == device_id)
                .order_by(fdb_attempts.c.run_id.desc(), fdb_attempts.c.id.desc())
                .limit(1)
            )
        ).first()
        tables = (await latest_queries(conn, [device_id], FORWARDING_TABLES))[device_id]
    on_port: dict[PortKey, list[tuple[Host, list[Sighting]]]] = {}
    for host in found:
        here: dict[PortKey, list[Sighting]] = {}
        for s in host.sightings:
            if s.device_id == device_id:
                here.setdefault(s.port_key, []).append(s)
        for key, at_port in here.items():
            on_port.setdefault(key, []).append((host, at_port))
    listed = sorted(
        (_port(p, on_port.get(p.key, [])) for p in ports),
        key=lambda p: (p.name is None, p.name or "", p.bridge_ports),
    )
    attempt = None if row is None else Attempt(row.run_id, row.status, row.query_id, row.detail)
    return DeviceHosts(
        device_id=device_id,
        attempt=attempt,
        tables=tables,
        ports=tuple(listed),
        host_total=len(found),
    )


__all__ = ["FORWARDING_TABLES", "DeviceHosts", "DevicePort", "PortHost", "device_hosts"]

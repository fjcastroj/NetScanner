# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""End-host inventory, computed in one read-only transaction (add-host-location D5, D8, D17).

Nothing is stored for a host. A host is a unicast MAC address seen in a
stored learned forwarding entry, or in an IP-MAC entry of type ``dynamic``,
``static`` or ``other``, that is not a known MAC address of a managed device
(an interface physical address, or a chassis identifier of subtype MAC
address).

Presence of a forwarding entry follows D17: the entry is present when the
latest ``complete`` forwarding-table attempt of its device confirmed it (its
``entry_last_complete_query_id`` is that attempt's query). A present entry is
a sighting, confirmed when that attempt is also the device's latest attempt,
unconfirmed otherwise, with the latest attempt's status as its reason. An
entry not present is history only.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.hosts.location import Location, PortKey, Sighting, locate
from netscanner.hosts.roles import (
    IF_TYPE_LAG,
    MacFact,
    Member,
    NeighbourFact,
    Port,
    PortRole,
    ReportFact,
    Signals,
    port_role,
)
from netscanner.neighbors import DeviceNeighbors, NeighborView, read_all_neighbors
from netscanner.store import reading
from netscanner.store.errors import StoreError
from netscanner.store.models import (
    aggregate_members,
    devices,
    fdb_attempts,
    fdb_entries,
    interfaces,
    ip_mac_entries,
    snmp_queries,
)
from netscanner.store.registry import Origin
from netscanner.store.service import Store

HOST_IP_MAC_TYPES = ("dynamic", "static", "other")
IF_STACK = "IF-MIB::ifStackTable"
LLDP_CHASSIS_MAC = 4  # LldpChassisIdSubtype macAddress
LLDP_PORT_SUBTYPES_BY_NAME = (1, 5, 7)  # interfaceAlias, interfaceName, local


# --- Views ------------------------------------------------------------------------


@dataclass(frozen=True)
class Source:
    """Provenance of an observed host value: the stored entry it comes from."""

    table: str
    record_id: int
    device_id: int
    device_name: str | None
    mib_object: str
    query_id: int
    first_seen_at: datetime
    last_seen_at: datetime
    present: bool
    stale: bool
    origin: str = str(Origin.OBSERVED)
    method: str | None = None


@dataclass(frozen=True)
class HostAddress:
    address: str
    source: Source


@dataclass(frozen=True)
class HostVlan:
    vlan_id: int
    source: Source


@dataclass(frozen=True)
class HistoryEntry:
    """One stored entry of the host, present or not (D8)."""

    table: str  # fdb_entries or ip_mac_entries
    record_id: int
    device_id: int
    device_name: str | None
    first_seen_at: datetime
    last_seen_at: datetime
    present: bool
    stale: bool
    bridge_port: int | None = None
    port_name: str | None = None
    vlan_id: int | None = None
    ip_address: str | None = None


@dataclass(frozen=True)
class Host:
    mac: str
    addresses: tuple[HostAddress, ...]
    vlans: tuple[HostVlan, ...]
    first_seen_at: datetime
    last_seen_at: datetime
    location: Location
    sightings: tuple[Sighting, ...]
    history: tuple[HistoryEntry, ...]


@dataclass(frozen=True)
class Attempt:
    run_id: int
    status: str
    query_id: int | None
    detail: str | None


@dataclass
class _Attempts:
    latest: dict[int, Attempt] = field(default_factory=dict)
    latest_complete: dict[int, Attempt] = field(default_factory=dict)

    def unconfirmed_devices(self) -> tuple[int, ...]:
        """Devices with a complete attempt whose latest attempt is not complete (D17)."""
        return tuple(
            sorted(
                d
                for d, a in self.latest.items()
                if d in self.latest_complete and a.status != "complete"
            )
        )


# --- Reading --------------------------------------------------------------------------


async def hosts(
    store: Store,
    *,
    macs: Iterable[str] | None = None,
    ip_address: str | None = None,
    device_id: int | None = None,
) -> list[Host]:
    """The hosts from one consistent, read-only snapshot of the database."""
    async with store.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        return await read_hosts(
            conn,
            store.clock(),
            store.stale_after,
            macs=macs,
            ip_address=ip_address,
            device_id=device_id,
        )


async def read_hosts(
    conn: AsyncConnection,
    now: datetime,
    stale_after: timedelta,
    *,
    macs: Iterable[str] | None = None,
    ip_address: str | None = None,
    device_id: int | None = None,
) -> list[Host]:
    """Every host, or those with one of ``macs``, an IP-MAC entry for
    ``ip_address``, or a forwarding entry on ``device_id``; ordered by MAC address."""
    managed = await _managed_macs(conn)
    wanted = await _wanted(conn, macs, ip_address, device_id)
    if wanted is not None:
        wanted -= set(managed)
        if not wanted:
            return []
    fdb_rows = await _fdb_rows(conn, wanted)
    fdb_rows = [r for r in fdb_rows if r["mac"] not in managed]
    ip_rows = [
        r
        for r in await _ip_mac_rows(conn, now, stale_after, wanted)
        if _ip_mac(r) not in managed and _unicast(_ip_mac(r))
    ]
    if not fdb_rows and not ip_rows:
        return []

    attempts = await _attempts(conn)
    presence = {r["id"]: _present(r, attempts) for r in fdb_rows}
    present_rows = [r for r in fdb_rows if presence[r["id"]]]
    names = await _device_names(
        conn,
        {r["device_id"] for r in fdb_rows} | {r.device_id for r in ip_rows},
    )
    ifaces = await _interfaces(
        conn,
        {r["interface_id"] for r in fdb_rows} | {r["port_interface_id"] for r in fdb_rows},
    )
    roles = await _roles(conn, now, stale_after, present_rows, ifaces, managed, attempts, names)

    by_mac: dict[str, dict[str, list[Any]]] = defaultdict(lambda: {"fdb": [], "ip": []})
    for row in fdb_rows:
        by_mac[row["mac"]]["fdb"].append(row)
    for record in ip_rows:
        by_mac[_ip_mac(record)]["ip"].append(record)

    unconfirmed_devices = attempts.unconfirmed_devices()
    out = []
    for mac in sorted(by_mac):
        found = by_mac[mac]
        sightings = [
            _sighting(row, attempts, roles, ifaces, names)
            for row in found["fdb"]
            if presence[row["id"]]
        ]
        sightings.sort(key=lambda s: (not s.confirmed, s.device_id, s.bridge_port, s.entry_id))
        location = locate(
            sightings, unconfirmed_devices=unconfirmed_devices, now=now, stale_after=stale_after
        )
        history = [
            _fdb_history(row, presence[row["id"]], ifaces, names, now, stale_after)
            for row in found["fdb"]
        ] + [_ip_history(record, names) for record in found["ip"]]
        history.sort(key=lambda h: (h.last_seen_at, h.record_id), reverse=True)
        out.append(
            Host(
                mac=mac,
                addresses=tuple(_addresses(found["ip"], names)),
                vlans=tuple(_vlans(found["fdb"], presence, names, now, stale_after)),
                first_seen_at=min(h.first_seen_at for h in history),
                last_seen_at=max(h.last_seen_at for h in history),
                location=location,
                sightings=tuple(sightings),
                history=tuple(history),
            )
        )
    return out


async def port_roles(store: Store, device_id: int) -> dict[int | None, PortRole]:
    """The role of every port of one device with a present learned entry, managed
    MAC addresses included, from one read-only snapshot (D6)."""
    async with store.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        return await read_port_roles(conn, store.clock(), store.stale_after, device_id)


async def read_port_roles(
    conn: AsyncConnection, now: datetime, stale_after: timedelta, device_id: int
) -> dict[int | None, PortRole]:
    """Keyed by the port's interface id (None: entries without an interface)."""
    ports = await read_device_ports(conn, now, stale_after, device_id)
    return {p.interface_id: p.role for p in ports}


@dataclass(frozen=True)
class DevicePortEntries:
    """A port of one device with present learned entries, managed MAC addresses
    included, after the ``ifStackTable`` translation; with its role (D6)."""

    key: PortKey
    device_name: str | None
    interface_id: int | None
    name: str | None
    bridge_ports: tuple[int, ...]
    entry_ids: tuple[int, ...]
    role: PortRole


async def read_device_ports(
    conn: AsyncConnection, now: datetime, stale_after: timedelta, device_id: int
) -> list[DevicePortEntries]:
    """Every port of the device with a present entry; one per translated
    interface, or per bridge port when the entry has no interface."""
    managed = await _managed_macs(conn)
    attempts = await _attempts(conn)
    rows = [r for r in await _fdb_rows(conn, None, device_id) if _present(r, attempts)]
    names = await _device_names(conn, {device_id})
    ifaces = await _interfaces(conn, {r["port_interface_id"] for r in rows})
    roles = await _roles(conn, now, stale_after, rows, ifaces, managed, attempts, names)
    grouped: dict[PortKey, list[dict[str, Any]]] = {}
    for r in rows:
        interface = r["port_interface_id"]
        key: PortKey = (
            (device_id, "interface", interface)
            if interface is not None
            else (device_id, "bridge_port", r["bridge_port"])
        )
        grouped.setdefault(key, []).append(r)
    out = []
    for key, group in grouped.items():
        interface = group[0]["port_interface_id"]
        out.append(
            DevicePortEntries(
                key=key,
                device_name=names.get(device_id),
                interface_id=interface,
                name=_name(ifaces, interface),
                bridge_ports=tuple(sorted({r["bridge_port"] for r in group})),
                entry_ids=tuple(sorted(r["id"] for r in group)),
                role=roles[(device_id, interface)],
            )
        )
    return out


# --- Managed MAC addresses and the hosts wanted ----------------------------------------


def _unicast(mac: str) -> bool:
    return int(mac.split(":", 1)[0], 16) & 1 == 0


def _mac_or_none(value: str | None) -> str | None:
    if value is None:
        return None
    parts = value.split(":")
    if len(parts) != 6 or not all(len(p) == 2 for p in parts):
        return None
    try:
        return ":".join(f"{int(p, 16):02x}" for p in parts)
    except ValueError:
        return None


async def _managed_macs(conn: AsyncConnection) -> dict[str, int]:
    """Known MAC addresses of managed devices, with the device holding each (D5)."""
    found: dict[str, int] = {}
    rows = await conn.execute(
        select(interfaces.c.phys_address, interfaces.c.device_id).where(
            interfaces.c.phys_address.is_not(None)
        )
    )
    for mac, device in rows:
        found.setdefault(str(mac), device)
    rows = await conn.execute(
        select(devices.c.chassis_id, devices.c.id).where(
            devices.c.chassis_id_subtype == LLDP_CHASSIS_MAC
        )
    )
    for chassis, device in rows:
        mac = _mac_or_none(chassis)
        if mac is not None:
            found.setdefault(mac, device)
    return found


async def _wanted(
    conn: AsyncConnection,
    macs: Iterable[str] | None,
    ip_address: str | None,
    device_id: int | None,
) -> set[str] | None:
    if macs is None and ip_address is None and device_id is None:
        return None
    wanted: set[str] = set()
    if macs is not None:
        wanted |= {m.lower() for m in macs}
    if ip_address is not None:
        rows = await conn.execute(
            select(ip_mac_entries.c.mac_address).where(
                ip_mac_entries.c.ip_address == ip_address,
                ip_mac_entries.c.entry_type.in_(HOST_IP_MAC_TYPES),
            )
        )
        wanted |= {str(m) for m in rows.scalars()}
    if device_id is not None:
        rows = await conn.execute(
            select(fdb_entries.c.mac_address).where(fdb_entries.c.device_id == device_id)
        )
        wanted |= {str(m) for m in rows.scalars()}
    return wanted


# --- Stored entries -------------------------------------------------------------------------


async def _fdb_rows(
    conn: AsyncConnection, macs: set[str] | None, device_id: int | None = None
) -> list[dict[str, Any]]:
    q = snmp_queries.alias("q")
    stmt = (
        select(fdb_entries, q.c.mib_object.label("entry_mib_object"))
        .join(q, q.c.id == fdb_entries.c.entry_last_query_id)
        .order_by(fdb_entries.c.id)
    )
    if macs is not None:
        stmt = stmt.where(fdb_entries.c.mac_address.in_(sorted(macs)))
    if device_id is not None:
        stmt = stmt.where(fdb_entries.c.device_id == device_id)
    rows = []
    for r in await conn.execute(stmt):
        row = dict(r._mapping)
        row["mac"] = str(row["mac_address"])
        rows.append(row)
    return rows


async def _ip_mac_rows(
    conn: AsyncConnection, now: datetime, stale_after: timedelta, macs: set[str] | None
) -> list[reading.RecordView]:
    conditions = [ip_mac_entries.c.entry_type.in_(HOST_IP_MAC_TYPES)]
    if macs is not None:
        conditions.append(ip_mac_entries.c.mac_address.in_(sorted(macs)))
    return await reading.read_ip_mac_where(conn, now, stale_after, *conditions)


def _ip_mac(record: reading.RecordView) -> str:
    entry = record.groups["entry"]
    return "" if entry is None else str(entry.values["mac_address"])


async def _attempts(conn: AsyncConnection) -> _Attempts:
    """Each device's latest attempt and latest complete attempt (D17)."""
    found = _Attempts()
    columns = (
        fdb_attempts.c.device_id,
        fdb_attempts.c.run_id,
        fdb_attempts.c.status,
        fdb_attempts.c.query_id,
        fdb_attempts.c.detail,
    )
    order = (fdb_attempts.c.device_id, fdb_attempts.c.run_id.desc(), fdb_attempts.c.id.desc())
    for target, condition in (
        (found.latest, None),
        (found.latest_complete, fdb_attempts.c.status == "complete"),
    ):
        stmt = select(*columns).ext(distinct_on(fdb_attempts.c.device_id)).order_by(*order)
        if condition is not None:
            stmt = stmt.where(condition)
        for r in await conn.execute(stmt):
            target[r.device_id] = Attempt(r.run_id, r.status, r.query_id, r.detail)
    return found


def _present(row: dict[str, Any], attempts: _Attempts) -> bool:
    complete = attempts.latest_complete.get(row["device_id"])
    return complete is not None and row["entry_last_complete_query_id"] == complete.query_id


async def _device_names(conn: AsyncConnection, ids: set[int]) -> dict[int, str | None]:
    if not ids:
        return {}
    rows = await conn.execute(select(devices.c.id, devices.c.sys_name).where(devices.c.id.in_(ids)))
    return {r.id: r.sys_name for r in rows}


@dataclass(frozen=True)
class _Interface:
    id: int
    device_id: int
    name: str | None
    if_type: int | None


async def _interfaces(conn: AsyncConnection, ids: set[int | None]) -> dict[int, _Interface]:
    wanted = {i for i in ids if i is not None}
    if not wanted:
        return {}
    rows = await conn.execute(
        select(
            interfaces.c.id,
            interfaces.c.device_id,
            interfaces.c.if_name,
            interfaces.c.if_descr,
            interfaces.c.if_type,
        ).where(interfaces.c.id.in_(wanted))
    )
    return {r.id: _Interface(r.id, r.device_id, r.if_name or r.if_descr, r.if_type) for r in rows}


# --- Port roles ------------------------------------------------------------------------------


async def _roles(
    conn: AsyncConnection,
    now: datetime,
    stale_after: timedelta,
    present_rows: list[dict[str, Any]],
    ifaces: dict[int, _Interface],
    managed: dict[str, int],
    attempts: _Attempts,
    names: dict[int, str | None],
) -> dict[tuple[int, int | None], PortRole]:
    """The role of every port involved, keyed by (device, port interface)."""
    ports = {(r["device_id"], r["port_interface_id"]) for r in present_rows}
    if not ports:
        return {}
    devices_involved = {d for d, _ in ports}
    aggregates = {
        p for _, p in ports if p is not None and p in ifaces and ifaces[p].if_type == IF_TYPE_LAG
    }
    members = await _members(conn, aggregates)
    stack_complete = await _stack_complete(conn, devices_involved)
    views = await read_all_neighbors(conn, now, stale_after)
    member_names = await _interfaces(conn, {m.interface_id for ms in members.values() for m in ms})
    members = {
        a: tuple(
            Member(m.interface_id, m.record_id, _name(member_names, m.interface_id)) for m in ms
        )
        for a, ms in members.items()
    }
    signals = await _signals(conn, views, devices_involved, managed, attempts, names)
    roles: dict[tuple[int, int | None], PortRole] = {}
    for device, interface in ports:
        info = ifaces.get(interface) if interface is not None else None
        port = Port(
            interface_id=interface,
            name=info.name if info else None,
            if_type=info.if_type if info else None,
            members=members.get(interface, ()) if interface is not None else (),
            stack_complete=stack_complete.get(device, False),
        )
        roles[(device, interface)] = port_role(port, signals.get(device, Signals()))
    return roles


def _name(found: dict[int, _Interface], interface_id: int | None) -> str | None:
    if interface_id is None or interface_id not in found:
        return None
    return found[interface_id].name


async def _members(conn: AsyncConnection, aggregates: set[int]) -> dict[int, list[Member]]:
    """Present aggregate members (D16): confirmed by the latest complete ifStackTable query."""
    if not aggregates:
        return {}
    latest = _latest_complete_query(IF_STACK)
    rows = await conn.execute(
        select(
            aggregate_members.c.id,
            aggregate_members.c.aggregate_interface_id,
            aggregate_members.c.member_interface_id,
        )
        .join(latest, latest.c.device_id == aggregate_members.c.device_id)
        .where(
            aggregate_members.c.aggregate_interface_id.in_(aggregates),
            aggregate_members.c.last_complete_query_id == latest.c.id,
        )
        .order_by(aggregate_members.c.member_if_index)
    )
    found: dict[int, list[Member]] = defaultdict(list)
    for r in rows:
        found[r.aggregate_interface_id].append(Member(r.member_interface_id, r.id))
    return found


def _latest_complete_query(mib_object: str) -> Any:
    """Each device's latest complete query of ``mib_object``, as a subquery."""
    return (
        select(snmp_queries.c.device_id, snmp_queries.c.id)
        .ext(distinct_on(snmp_queries.c.device_id))
        .where(
            snmp_queries.c.mib_object == mib_object,
            snmp_queries.c.outcome.in_(("ok", "empty")),
            snmp_queries.c.rejected_count == 0,
        )
        .order_by(
            snmp_queries.c.device_id, snmp_queries.c.started_at.desc(), snmp_queries.c.id.desc()
        )
        .subquery()
    )


async def _stack_complete(conn: AsyncConnection, device_ids: set[int]) -> dict[int, bool]:
    """Whether each device's latest ifStackTable query was complete (D6)."""
    rows = await conn.execute(
        select(snmp_queries.c.device_id, snmp_queries.c.outcome, snmp_queries.c.rejected_count)
        .ext(distinct_on(snmp_queries.c.device_id))
        .where(
            snmp_queries.c.mib_object == IF_STACK,
            snmp_queries.c.device_id.in_(device_ids),
        )
        .order_by(
            snmp_queries.c.device_id, snmp_queries.c.started_at.desc(), snmp_queries.c.id.desc()
        )
    )
    return {r.device_id: r.outcome in ("ok", "empty") and r.rejected_count == 0 for r in rows}


def _present_entry(view: NeighborView) -> bool:
    entry = view.record.groups.get("entry")
    return entry is not None and entry.presence.state == "present"


def _linked_device(view: NeighborView) -> int | None:
    if view.match.status == "linked" and len(view.match.devices) == 1:
        return view.match.devices[0].device.id
    return None


async def _signals(
    conn: AsyncConnection,
    views: dict[int, DeviceNeighbors],
    devices_involved: set[int],
    managed: dict[str, int],
    attempts: _Attempts,
    names: dict[int, str | None],
) -> dict[int, Signals]:
    neighbours: dict[int, dict[int, list[NeighbourFact]]] = defaultdict(lambda: defaultdict(list))
    reports: dict[int, dict[int, list[ReportFact]]] = defaultdict(lambda: defaultdict(list))
    macs: dict[int, dict[int, list[MacFact]]] = defaultdict(lambda: defaultdict(list))

    # Present neighbour entries reported by the devices involved, on a mapped interface.
    for device in devices_involved:
        for view in views.get(device, DeviceNeighbors(device, {}, [])).items:
            interface = view.local_port.interface_id
            if interface is None or not _present_entry(view):
                continue
            linked = _linked_device(view)
            entry = view.record.groups["entry"]
            neighbours[device][interface].append(
                NeighbourFact(
                    entry_id=view.record.id,
                    protocol=view.protocol,
                    interface_id=interface,
                    managed_device_id=linked,
                    managed_device_name=(
                        next(d.device.name for d in view.match.devices) if linked else None
                    ),
                    capabilities=(
                        tuple(view.capabilities.names)
                        if view.capabilities is not None and view.capabilities.names is not None
                        else None
                    ),
                    last_seen_at=entry.last_seen_at if entry else None,
                )
            )

    # Present entries of other managed devices naming a device involved.
    by_name = await _interfaces_by_name(conn, devices_involved)
    local_ids = _local_port_ids(views, devices_involved)
    for reporter, view_set in views.items():
        for view in view_set.items:
            target = _linked_device(view)
            if target not in devices_involved or target == reporter or not _present_entry(view):
                continue
            interface = _reported_interface(
                view, by_name.get(target, {}), local_ids.get(target, {})
            )
            if interface is None:
                continue
            reports[target][interface].append(
                ReportFact(
                    entry_id=view.record.id,
                    reporter_device_id=reporter,
                    reporter_name=await _name_of(conn, reporter, names),
                    interface_id=interface,
                )
            )

    # Present learned entries holding another managed device's MAC address.
    if managed:
        rows = await conn.execute(
            select(
                fdb_entries.c.id,
                fdb_entries.c.device_id,
                fdb_entries.c.mac_address,
                fdb_entries.c.port_interface_id,
                fdb_entries.c.entry_last_complete_query_id,
            ).where(
                fdb_entries.c.device_id.in_(devices_involved),
                fdb_entries.c.mac_address.in_(sorted(managed)),
                fdb_entries.c.port_interface_id.is_not(None),
            )
        )
        for r in rows:
            owner = managed[str(r.mac_address)]
            row = {
                "device_id": r.device_id,
                "entry_last_complete_query_id": r.entry_last_complete_query_id,
            }
            if owner == r.device_id or not _present(row, attempts):
                continue
            macs[r.device_id][r.port_interface_id].append(
                MacFact(r.id, r.port_interface_id, owner, await _name_of(conn, owner, names))
            )

    return {
        d: Signals(dict(neighbours[d]), dict(reports[d]), dict(macs[d])) for d in devices_involved
    }


async def _name_of(
    conn: AsyncConnection, device_id: int, names: dict[int, str | None]
) -> str | None:
    if device_id not in names:
        names.update(await _device_names(conn, {device_id}))
    return names.get(device_id)


async def _interfaces_by_name(
    conn: AsyncConnection, device_ids: set[int]
) -> dict[int, dict[str, set[int]]]:
    rows = await conn.execute(
        select(
            interfaces.c.id, interfaces.c.device_id, interfaces.c.if_name, interfaces.c.if_descr
        ).where(interfaces.c.device_id.in_(device_ids))
    )
    found: dict[int, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
    for r in rows:
        for name in {r.if_name, r.if_descr} - {None}:
            found[r.device_id][name].add(r.id)
    return found


def _local_port_ids(
    views: dict[int, DeviceNeighbors], device_ids: set[int]
) -> dict[int, dict[str, set[int]]]:
    """LLDP local port ids of each device, from its own entries' local_map group."""
    found: dict[int, dict[str, set[int]]] = defaultdict(lambda: defaultdict(set))
    for device in device_ids:
        for view in views.get(device, DeviceNeighbors(device, {}, [])).items:
            local = view.record.groups.get("local_map")
            if local is None or view.local_port.interface_id is None:
                continue
            port_id = local.values.get("local_port_id")
            if port_id is not None:
                found[device][str(port_id)].add(view.local_port.interface_id)
    return found


def _reported_interface(
    view: NeighborView, by_name: dict[str, set[int]], local_ids: dict[str, set[int]]
) -> int | None:
    """The interface a neighbour entry's remote port names, when exactly one matches.

    A CDP port, and an LLDP port id of subtype interfaceAlias, interfaceName or
    local, is compared with the device's interface names; an LLDP port id is
    also compared with the device's own LLDP local port ids.
    """
    entry = view.record.groups.get("entry")
    if entry is None:
        return None
    port = entry.values.get("remote_port_id")
    if port is None:
        return None
    port = str(port)
    subtype = entry.values.get("remote_port_id_subtype")
    found: set[int] = set()
    if view.protocol == "cdp" or subtype in LLDP_PORT_SUBTYPES_BY_NAME:
        found |= by_name.get(port, set())
    if view.protocol == "lldp":
        found |= local_ids.get(port, set())
    return next(iter(found)) if len(found) == 1 else None


# --- Host parts ---------------------------------------------------------------------------


def _sighting(
    row: dict[str, Any],
    attempts: _Attempts,
    roles: dict[tuple[int, int | None], PortRole],
    ifaces: dict[int, _Interface],
    names: dict[int, str | None],
) -> Sighting:
    device = row["device_id"]
    latest = attempts.latest[device]
    complete = attempts.latest_complete[device]
    confirmed = latest.status == "complete" and latest.query_id == complete.query_id
    return Sighting(
        entry_id=row["id"],
        device_id=device,
        device_name=names.get(device),
        bridge_port=row["bridge_port"],
        bridge_interface_name=_name(ifaces, row["interface_id"]),
        port_interface_id=row["port_interface_id"],
        port_name=_name(ifaces, row["port_interface_id"]),
        vlan_id=row["vlan_id"],
        stack_failure=row["stack_failure"],
        first_seen_at=row["entry_first_seen_at"],
        last_seen_at=row["entry_last_seen_at"],
        role=roles[(device, row["port_interface_id"])],
        confirmed=confirmed,
        attempt_status=latest.status,
        attempt_detail=latest.detail,
        confirmed_run_id=complete.run_id,
    )


def _fdb_history(
    row: dict[str, Any],
    present: bool,
    ifaces: dict[int, _Interface],
    names: dict[int, str | None],
    now: datetime,
    stale_after: timedelta,
) -> HistoryEntry:
    return HistoryEntry(
        table="fdb_entries",
        record_id=row["id"],
        device_id=row["device_id"],
        device_name=names.get(row["device_id"]),
        first_seen_at=row["entry_first_seen_at"],
        last_seen_at=row["entry_last_seen_at"],
        present=present,
        stale=now - row["entry_last_seen_at"] > stale_after,
        bridge_port=row["bridge_port"],
        port_name=_name(ifaces, row["port_interface_id"]) or _name(ifaces, row["interface_id"]),
        vlan_id=row["vlan_id"],
    )


def _ip_history(record: reading.RecordView, names: dict[int, str | None]) -> HistoryEntry:
    entry = record.groups["entry"]
    if entry is None:  # a required group: never missing in a stored row
        raise StoreError("IP-MAC entry without its entry group")
    return HistoryEntry(
        table="ip_mac_entries",
        record_id=record.id,
        device_id=record.device_id,
        device_name=names.get(record.device_id),
        first_seen_at=entry.first_seen_at,
        last_seen_at=entry.last_seen_at,
        present=entry.presence.state == "present",
        stale=entry.stale,
        ip_address=record.key["ip_address"],
    )


def _addresses(
    records: list[reading.RecordView], names: dict[int, str | None]
) -> list[HostAddress]:
    out = []
    for record in records:
        entry = record.groups["entry"]
        if entry is None:
            continue
        out.append(
            HostAddress(
                address=record.key["ip_address"],
                source=Source(
                    table="ip_mac_entries",
                    record_id=record.id,
                    device_id=record.device_id,
                    device_name=names.get(record.device_id),
                    mib_object=entry.mib_object,
                    query_id=entry.query_id,
                    first_seen_at=entry.first_seen_at,
                    last_seen_at=entry.last_seen_at,
                    present=entry.presence.state == "present",
                    stale=entry.stale,
                ),
            )
        )
    return sorted(out, key=lambda a: (not a.source.present, a.address, a.source.record_id))


def _vlans(
    rows: list[dict[str, Any]],
    presence: dict[int, bool],
    names: dict[int, str | None],
    now: datetime,
    stale_after: timedelta,
) -> list[HostVlan]:
    """VLANs of the host's present forwarding entries, observed through ``fdb-id-vlan``."""
    out = []
    for row in rows:
        if row["vlan_id"] is None or not presence[row["id"]]:
            continue
        out.append(
            HostVlan(
                vlan_id=row["vlan_id"],
                source=Source(
                    table="fdb_entries",
                    record_id=row["id"],
                    device_id=row["device_id"],
                    device_name=names.get(row["device_id"]),
                    mib_object=row["entry_mib_object"],
                    query_id=row["entry_last_query_id"],
                    first_seen_at=row["entry_first_seen_at"],
                    last_seen_at=row["entry_last_seen_at"],
                    present=True,
                    stale=now - row["entry_last_seen_at"] > stale_after,
                    method=row["vlan_map_method"],
                ),
            )
        )
    return sorted(out, key=lambda v: (v.vlan_id, v.source.record_id))


__all__ = [
    "HOST_IP_MAC_TYPES",
    "Attempt",
    "DevicePortEntries",
    "HistoryEntry",
    "Host",
    "HostAddress",
    "HostVlan",
    "Source",
    "hosts",
    "port_roles",
    "read_device_ports",
    "read_hosts",
    "read_port_roles",
]

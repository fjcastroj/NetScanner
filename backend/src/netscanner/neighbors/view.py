# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Neighbour view of one device (add-device-neighbors D2 to D8).

One read transaction: the stored neighbour entries with their provenance,
then batched lookups for the local interfaces, the devices and addresses
they may match, the discovery records of their advertised addresses and the
latest query of each neighbour table. Nothing is written and no SNMP query
is sent.

- **Match** (D3): ``neighbor-chassis-id`` (LLDP entries only) and
  ``neighbor-management-address``, always inferred, with evidence naming the
  records and values compared. Several devices are a conflict, never a link.
- **Candidacy** (D4): for an unlinked entry, per advertised address, the
  latest discovery or rediscovery run that recorded it and its result; or why
  no run ever did.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Literal

from sqlalchemy import and_, or_, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.discovery import cdp, mapping
from netscanner.store import reading
from netscanner.store.models import (
    collection_runs,
    device_addresses,
    devices,
    interfaces,
    run_devices,
    snmp_queries,
)
from netscanner.store.reading import GroupView, RecordView
from netscanner.store.registry import Origin, get_method
from netscanner.store.service import Store

NEIGHBOR_TABLES = (
    "LLDP-MIB::lldpRemTable",
    "LLDP-MIB::lldpRemManAddrTable",
    "CISCO-CDP-MIB::cdpCacheTable",
)
DISCOVERY_KINDS = ("discovery", "rediscovery")
CHASSIS_METHOD = "neighbor-chassis-id"
ADDRESS_METHOD = "neighbor-management-address"
CHASSIS_ADDRESS_METHOD = "neighbor-chassis-address"
CAPABILITY_METHODS = {"lldp": "lldp-capabilities-bits", "cdp": "cdp-capabilities-bits"}

LocalPortState = Literal["mapped", "unmapped", "not_evaluated"]
MatchStatus = Literal["linked", "conflict", "none"]
# Why an unlinked entry was never a candidate (device-neighbors spec).
NeverReason = Literal["no_management_address", "management_addresses_unknown", "not_recorded"]


@dataclass(frozen=True)
class TableState:
    """The latest query of one neighbour table on the device."""

    query_id: int
    run_id: int
    outcome: str
    indicator: str | None
    started_at: datetime


@dataclass(frozen=True)
class DeviceRef:
    id: int
    name: str | None


@dataclass(frozen=True)
class LocalPort:
    state: LocalPortState
    interface_id: int | None = None
    if_index: int | None = None
    if_name: str | None = None
    failure: str | None = None


@dataclass(frozen=True)
class Capabilities:
    """Stored raw value and its decoding; the decoding is observed (MIB definition)."""

    raw: str | None
    names: list[str] | None
    method: str
    origin: str = str(Origin.OBSERVED)


@dataclass(frozen=True)
class MethodSupport:
    method: str
    version: int
    evidence: dict[str, Any]


@dataclass(frozen=True)
class MatchedDevice:
    device: DeviceRef
    methods: list[MethodSupport]


@dataclass(frozen=True)
class Match:
    status: MatchStatus
    devices: list[MatchedDevice] = field(default_factory=list)
    origin: str = str(Origin.INFERRED)


@dataclass(frozen=True)
class AddressCandidacy:
    """What the latest discovery run that recorded an address did with it."""

    address: str
    # "device", a skip reason, "unresolved" (the run gave no result), or
    # "not_recorded" (no run recorded this address).
    result: str
    run_id: int | None = None
    run_status: str | None = None
    run_requested_at: datetime | None = None
    reached_via: str | None = None
    depth: int | None = None
    found_from: DeviceRef | None = None
    device: DeviceRef | None = None


@dataclass(frozen=True)
class Candidacy:
    """``reason`` is set when no run recorded any advertised address."""

    reason: NeverReason | None
    addresses: list[AddressCandidacy] = field(default_factory=list)


@dataclass(frozen=True)
class NeighborView:
    record: RecordView
    protocol: str
    local_port: LocalPort
    chassis_subtype_name: str | None
    port_subtype_name: str | None
    capabilities: Capabilities | None
    # Advertised addresses: a list, [] when a complete query confirmed that
    # there is none, None when they were never retrieved.
    man_addresses: list[str] | None
    match: Match
    candidacy: Candidacy | None


@dataclass(frozen=True)
class DeviceNeighbors:
    device_id: int
    tables: dict[str, TableState | None]
    items: list[NeighborView]


# --- Reading ------------------------------------------------------------------


async def device_neighbors(store: Store, device_id: int) -> DeviceNeighbors:
    """The view from one consistent snapshot of the database, read-only."""
    async with store.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        return await read_device_neighbors(conn, device_id, store.clock(), store.stale_after)


async def read_device_neighbors(
    conn: AsyncConnection, device_id: int, now: datetime, stale_after: timedelta
) -> DeviceNeighbors:
    """The neighbours of one device: :func:`read_all_neighbors` limited to it."""
    views = await read_all_neighbors(conn, now, stale_after, device_id=device_id)
    return views[device_id]


async def read_all_neighbors(
    conn: AsyncConnection,
    now: datetime,
    stale_after: timedelta,
    *,
    device_id: int | None = None,
) -> dict[int, DeviceNeighbors]:
    """The neighbour view of every device (or one), with batched lookups (add-topology-view D1).

    Every inventoried device gets a view, with no items when it reported no
    neighbour. The match, candidacy and decodings are the same rules for one
    device and for all.
    """
    if device_id is None:
        device_ids = sorted((await conn.execute(select(devices.c.id))).scalars())
    else:
        device_ids = [device_id]
    records = await reading.read_neighbors(conn, device_id, now, stale_after)
    tables = await latest_queries(conn, device_ids)
    entries = [_Entry.of(record) for record in records]

    ifaces = await _interfaces(conn, {e.local_interface_id for e in entries} - {None})
    chassis = await _devices_by_chassis(conn, {e.chassis for e in entries} - {None})
    addresses = await _addresses(
        conn,
        {a for e in entries for a in e.addresses or []}
        | {e.chassis_address for e in entries if e.chassis_address is not None},
    )
    matches = {e.record.id: _match(e, chassis, addresses) for e in entries}
    unlinked = [e for e in entries if matches[e.record.id].status == "none"]
    recorded = await _latest_records(conn, {a for e in unlinked for a in e.addresses or []})

    names = await _device_names(
        conn,
        {d.device.id for m in matches.values() for d in m.devices}
        | {r.device_id for r in recorded.values() if r.device_id is not None}
        | {r.found_from_device_id for r in recorded.values() if r.found_from_device_id},
    )
    items = [
        NeighborView(
            record=e.record,
            protocol=e.protocol,
            local_port=_local_port(e, ifaces),
            chassis_subtype_name=_subtype(e, "remote_chassis_id_subtype"),
            port_subtype_name=_subtype(e, "remote_port_id_subtype"),
            capabilities=_capabilities(e),
            man_addresses=e.addresses,
            match=_named(matches[e.record.id], names),
            candidacy=(
                _candidacy(e, recorded, names) if matches[e.record.id].status == "none" else None
            ),
        )
        for e in entries
    ]
    by_device: dict[int, list[NeighborView]] = {d: [] for d in device_ids}
    for item in items:
        by_device.setdefault(item.record.device_id, []).append(item)
    return {
        d: DeviceNeighbors(device_id=d, tables=tables.get(d, _no_tables()), items=views)
        for d, views in by_device.items()
    }


@dataclass(frozen=True)
class _Entry:
    record: RecordView
    protocol: str
    entry: GroupView | None
    man: GroupView | None
    local: GroupView | None
    addresses: list[str] | None
    local_interface_id: int | None
    chassis: tuple[int, str] | None
    # A networkAddress chassis id decoded as an address (fix-lldp-binary-identifiers D5).
    chassis_address: str | None = None

    @classmethod
    def of(cls, record: RecordView) -> _Entry:
        entry, man, local = (record.groups.get(g) for g in ("entry", "man_addr", "local_map"))
        addresses: list[str] | None = None
        if man is not None:
            state = man.field_state("man_addresses")
            if state == "value":
                addresses = [_canonical(a) for a in man.values["man_addresses"]]
            elif state == "absent":
                addresses = []
        chassis = None
        protocol = record.key["protocol"]
        if protocol == "lldp" and entry is not None:
            subtype = entry.values["remote_chassis_id_subtype"]
            value = entry.values["remote_chassis_id"]
            if subtype is not None and value is not None:
                chassis = (subtype, value)
        chassis_address = None
        if chassis is not None and chassis[0] == mapping.LLDP_SUBTYPE_NETWORK_ADDRESS["chassis"]:
            chassis_address = _address_or_none(chassis[1])
        local_id = local.values["local_interface_id"] if local is not None else None
        return cls(
            record, protocol, entry, man, local, addresses, local_id, chassis, chassis_address
        )


def _canonical(address: str) -> str:
    return str(ipaddress.ip_address(address))


def _address_or_none(value: str) -> str | None:
    """An address decoded from a networkAddress identifier; hexadecimal is not one."""
    try:
        return _canonical(value)
    except ValueError:
        return None


def _no_tables(tables: tuple[str, ...] = NEIGHBOR_TABLES) -> dict[str, TableState | None]:
    return dict.fromkeys(tables)


async def latest_queries(
    conn: AsyncConnection, device_ids: list[int], tables: tuple[str, ...] = NEIGHBOR_TABLES
) -> dict[int, dict[str, TableState | None]]:
    """The latest query of each of ``tables`` on each device, in one query; None
    for a table never queried on the device."""
    found = {d: _no_tables(tables) for d in device_ids}
    if not device_ids:
        return found
    rows = await conn.execute(
        select(
            snmp_queries.c.device_id,
            snmp_queries.c.mib_object,
            snmp_queries.c.id,
            snmp_queries.c.run_id,
            snmp_queries.c.outcome,
            snmp_queries.c.indicator,
            snmp_queries.c.started_at,
        )
        .ext(distinct_on(snmp_queries.c.device_id, snmp_queries.c.mib_object))
        .where(
            snmp_queries.c.device_id.in_(device_ids),
            snmp_queries.c.mib_object.in_(tables),
        )
        .order_by(
            snmp_queries.c.device_id,
            snmp_queries.c.mib_object,
            snmp_queries.c.started_at.desc(),
            snmp_queries.c.id.desc(),
        )
    )
    for r in rows:
        found[r.device_id][r.mib_object] = TableState(
            r.id, r.run_id, r.outcome, r.indicator, r.started_at
        )
    return found


# --- Local port and decodings -----------------------------------------------


@dataclass(frozen=True)
class _Iface:
    id: int
    if_index: int
    if_name: str | None


async def _interfaces(conn: AsyncConnection, ids: set[Any]) -> dict[int, _Iface]:
    if not ids:
        return {}
    rows = await conn.execute(
        select(interfaces.c.id, interfaces.c.if_index, interfaces.c.if_name).where(
            interfaces.c.id.in_(sorted(ids))
        )
    )
    return {r.id: _Iface(r.id, r.if_index, r.if_name) for r in rows}


def _local_port(e: _Entry, ifaces: dict[int, _Iface]) -> LocalPort:
    if e.local is None:
        return LocalPort("not_evaluated")
    iface = ifaces.get(e.local_interface_id) if e.local_interface_id is not None else None
    if iface is not None:
        return LocalPort("mapped", iface.id, iface.if_index, iface.if_name)
    return LocalPort("unmapped", failure=e.local.values["local_map_failure"])


def _subtype(e: _Entry, name: str) -> str | None:
    if e.protocol != "lldp" or e.entry is None or e.entry.values[name] is None:
        return None
    table = (
        mapping.LLDP_CHASSIS_SUBTYPES
        if name == "remote_chassis_id_subtype"
        else mapping.LLDP_PORT_SUBTYPES
    )
    return table.get(e.entry.values[name])


def _capabilities(e: _Entry) -> Capabilities | None:
    if e.entry is None or e.entry.field_state("remote_capabilities") != "value":
        return None
    raw = e.entry.values["remote_capabilities"]
    decode = mapping.lldp_capabilities if e.protocol == "lldp" else cdp.capabilities
    return Capabilities(raw, decode(raw), CAPABILITY_METHODS[e.protocol])


# --- Match (D3) ----------------------------------------------------------------


@dataclass(frozen=True)
class _ChassisRow:
    id: int
    subtype: int
    value: str
    query_id: int
    seen_at: datetime


@dataclass(frozen=True)
class _AddressRow:
    id: int
    device_id: int
    address: str
    source: str
    query_id: int
    seen_at: datetime


async def _devices_by_chassis(
    conn: AsyncConnection, pairs: set[Any]
) -> dict[tuple[int, str], list[_ChassisRow]]:
    if not pairs:
        return {}
    rows = await conn.execute(
        select(
            devices.c.id,
            devices.c.chassis_id_subtype,
            devices.c.chassis_id,
            devices.c.chassis_last_query_id,
            devices.c.chassis_last_seen_at,
        ).where(
            or_(
                *(
                    and_(devices.c.chassis_id_subtype == s, devices.c.chassis_id == v)
                    for s, v in sorted(pairs)
                )
            )
        )
    )
    found: dict[tuple[int, str], list[_ChassisRow]] = {}
    for r in rows:
        found.setdefault((r.chassis_id_subtype, r.chassis_id), []).append(
            _ChassisRow(
                r.id,
                r.chassis_id_subtype,
                r.chassis_id,
                r.chassis_last_query_id,
                r.chassis_last_seen_at,
            )
        )
    return found


async def _addresses(conn: AsyncConnection, wanted: set[str]) -> dict[str, list[_AddressRow]]:
    if not wanted:
        return {}
    rows = await conn.execute(
        select(
            device_addresses.c.id,
            device_addresses.c.device_id,
            device_addresses.c.address,
            device_addresses.c.source,
            device_addresses.c.last_query_id,
            device_addresses.c.last_seen_at,
        )
        .where(device_addresses.c.address.in_([ipaddress.ip_address(a) for a in sorted(wanted)]))
        .order_by(device_addresses.c.id)
    )
    found: dict[str, list[_AddressRow]] = {}
    for r in rows:
        address = _canonical(str(r.address))
        found.setdefault(address, []).append(
            _AddressRow(r.id, r.device_id, address, r.source, r.last_query_id, r.last_seen_at)
        )
    return found


def _entry_input(group: GroupView | None, record: RecordView, snapshot: dict) -> dict[str, Any]:
    item: dict[str, Any] = {"table": "neighbor_entries", "id": record.id, "snapshot": snapshot}
    if group is not None:
        item["query_id"] = group.query_id
    return item


def _address_input(row: _AddressRow) -> dict[str, Any]:
    return {
        "table": "device_addresses",
        "id": row.id,
        "query_id": row.query_id,
        "seen_at": row.seen_at.isoformat(),
        "snapshot": {"address": row.address, "source": row.source},
    }


def _support(method: str, inputs: list[dict[str, Any]]) -> MethodSupport:
    version = get_method(method).version
    return MethodSupport(
        method,
        version,
        {"method": method, "version": version, "origin": str(Origin.INFERRED), "inputs": inputs},
    )


def _match(
    e: _Entry,
    chassis: dict[tuple[int, str], list[_ChassisRow]],
    addresses: dict[str, list[_AddressRow]],
) -> Match:
    by_device: dict[int, list[MethodSupport]] = {}
    if e.chassis is not None:
        for row in chassis.get(e.chassis, []):
            subtype, value = e.chassis
            inputs = [
                _entry_input(
                    e.entry,
                    e.record,
                    {"remote_chassis_id_subtype": subtype, "remote_chassis_id": value},
                ),
                {
                    "table": "devices",
                    "id": row.id,
                    "query_id": row.query_id,
                    "seen_at": row.seen_at.isoformat(),
                    "snapshot": {"chassis_id_subtype": row.subtype, "chassis_id": row.value},
                },
            ]
            by_device.setdefault(row.id, []).append(_support(CHASSIS_METHOD, inputs))
    address_inputs: dict[int, list[dict[str, Any]]] = {}
    for address in e.addresses or []:
        for row in addresses.get(address, []):
            address_inputs.setdefault(row.device_id, []).append(_address_input(row))
    for device_id, inputs in address_inputs.items():
        matched = sorted({i["snapshot"]["address"] for i in inputs})
        entry = _entry_input(e.man, e.record, {"man_addresses": matched})
        by_device.setdefault(device_id, []).append(_support(ADDRESS_METHOD, [entry, *inputs]))
    # A networkAddress chassis id decoded as an address (fix-lldp-binary-identifiers D5).
    chassis_inputs: dict[int, list[dict[str, Any]]] = {}
    if e.chassis_address is not None:
        for row in addresses.get(e.chassis_address, []):
            chassis_inputs.setdefault(row.device_id, []).append(_address_input(row))
    for device_id, inputs in chassis_inputs.items():
        snapshot = {
            "remote_chassis_id_subtype": mapping.LLDP_SUBTYPE_NETWORK_ADDRESS["chassis"],
            "remote_chassis_id": e.chassis_address,
        }
        entry = _entry_input(e.entry, e.record, snapshot)
        by_device.setdefault(device_id, []).append(
            _support(CHASSIS_ADDRESS_METHOD, [entry, *inputs])
        )
    found = [MatchedDevice(DeviceRef(d, None), m) for d, m in sorted(by_device.items())]
    if not found:
        return Match("none")
    return Match("linked" if len(found) == 1 else "conflict", found)


# --- Candidacy (D4) --------------------------------------------------------------


@dataclass(frozen=True)
class _Recorded:
    run_id: int
    run_status: str
    requested_at: datetime
    reached_via: str
    depth: int
    device_id: int | None
    skip_reason: str | None
    found_from_device_id: int | None


async def _latest_records(conn: AsyncConnection, wanted: set[str]) -> dict[str, _Recorded]:
    """Per address, its record in the latest discovery or rediscovery run."""
    if not wanted:
        return {}
    rows = await conn.execute(
        select(
            run_devices.c.target_address,
            run_devices.c.run_id,
            collection_runs.c.status,
            collection_runs.c.requested_at,
            run_devices.c.reached_via,
            run_devices.c.depth,
            run_devices.c.device_id,
            run_devices.c.skip_reason,
            run_devices.c.found_from_device_id,
        )
        .join(collection_runs, collection_runs.c.id == run_devices.c.run_id)
        .where(
            collection_runs.c.kind.in_(DISCOVERY_KINDS),
            run_devices.c.target_address.in_([ipaddress.ip_address(a) for a in sorted(wanted)]),
        )
        .order_by(collection_runs.c.requested_at.desc(), collection_runs.c.id.desc())
    )
    latest: dict[str, _Recorded] = {}
    for r in rows:
        address = _canonical(str(r.target_address))
        if address not in latest:
            latest[address] = _Recorded(
                r.run_id,
                r.status,
                r.requested_at,
                r.reached_via,
                r.depth,
                r.device_id,
                r.skip_reason,
                r.found_from_device_id,
            )
    return latest


def _candidacy(
    e: _Entry, recorded: dict[str, _Recorded], names: dict[int, str | None]
) -> Candidacy:
    if e.addresses is None:
        return Candidacy("management_addresses_unknown")
    if not e.addresses:
        return Candidacy("no_management_address")
    if not any(a in recorded for a in e.addresses):
        return Candidacy("not_recorded", [AddressCandidacy(a, "not_recorded") for a in e.addresses])
    out = []
    for address in e.addresses:
        r = recorded.get(address)
        if r is None:
            out.append(AddressCandidacy(address, "not_recorded"))
            continue
        if r.device_id is not None:
            result = "device"
        else:
            result = r.skip_reason or "unresolved"
        out.append(
            AddressCandidacy(
                address,
                result,
                r.run_id,
                r.run_status,
                r.requested_at,
                r.reached_via,
                r.depth,
                _ref(r.found_from_device_id, names),
                _ref(r.device_id, names),
            )
        )
    return Candidacy(None, out)


# --- Device names --------------------------------------------------------------------


async def _device_names(conn: AsyncConnection, ids: set[Any]) -> dict[int, str | None]:
    if not ids:
        return {}
    rows = await conn.execute(
        select(devices.c.id, devices.c.sys_name).where(devices.c.id.in_(sorted(ids)))
    )
    return {r.id: r.sys_name for r in rows}


def _ref(device_id: int | None, names: dict[int, str | None]) -> DeviceRef | None:
    return None if device_id is None else DeviceRef(device_id, names.get(device_id))


def _named(match: Match, names: dict[int, str | None]) -> Match:
    devices_ = [
        MatchedDevice(DeviceRef(d.device.id, names.get(d.device.id)), d.methods)
        for d in match.devices
    ]
    return Match(match.status, devices_, match.origin)

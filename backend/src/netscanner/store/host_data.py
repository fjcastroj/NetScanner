# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Retention of end-host data and its state in snapshots (add-host-location D9, D13).

End-host data is the data that can identify people: forwarding entries and
IP-MAC entries of type ``dynamic``, ``static`` or ``other`` whose MAC address
is not a known MAC address of a managed device (an interface physical
address, or a chassis identifier of subtype MAC address).

In a snapshot, the addresses of candidates that came from IP-MAC entries
(``reached_via`` ``ip-mac``) and did not answer are end-host data as well.

The retention deletes, in batches, end-host entries last seen before the
limit, and removes the end-host parts of evaluation snapshots of runs started
before it. It never touches ``local`` IP-MAC entries, entries of managed MAC
addresses, devices, interfaces, addresses, neighbour entries, runs, queries
or forwarding-table attempts. Deletion depends on the time since the last
observation, not on staleness.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta
from typing import Any, Literal

from sqlalchemy import String, and_, cast, exists, func, select, update
from sqlalchemy.ext.asyncio import AsyncConnection

from netscanner.store.models import (
    collection_runs,
    devices,
    evaluation_snapshots,
    fdb_entries,
    interfaces,
    ip_mac_entries,
)
from netscanner.store.polling import _delete_in_batches

END_HOST_IP_MAC_TYPES = ("dynamic", "static", "other")
CHASSIS_SUBTYPE_MAC = 4
HostDataState = Literal["removed", "present", "none_collected"]


# --- Retention of stored entries ---------------------------------------------------


def _not_managed(mac_column: Any) -> Any:
    """SQL: the MAC address is neither an interface's nor a MAC-address chassis id."""
    interface_mac = exists().where(interfaces.c.phys_address == mac_column)
    chassis_mac = exists().where(
        and_(
            devices.c.chassis_id_subtype == CHASSIS_SUBTYPE_MAC,
            func.lower(devices.c.chassis_id) == cast(mac_column, String),
        )
    )
    return and_(~interface_mac, ~chassis_mac)


async def apply_host_retention(
    conn: AsyncConnection, now: datetime, retention: timedelta, batch: int = 1000
) -> dict[str, int]:
    """Delete old end-host entries and purge old snapshots, in batches (D9).

    Returns counts only: no address or identifier.
    """
    limit = now - retention
    counts = {
        "fdb_entries": await _delete_in_batches(
            conn,
            fdb_entries,
            and_(
                fdb_entries.c.entry_last_seen_at < limit,
                _not_managed(fdb_entries.c.mac_address),
            ),
            batch,
        ),
        "ip_mac_entries": await _delete_in_batches(
            conn,
            ip_mac_entries,
            and_(
                ip_mac_entries.c.entry_type.in_(END_HOST_IP_MAC_TYPES),
                ip_mac_entries.c.last_seen_at < limit,
                _not_managed(ip_mac_entries.c.mac_address),
            ),
            batch,
        ),
    }
    counts["snapshots"] = await _purge_snapshots(conn, now, limit, batch)
    return counts


async def _purge_snapshots(
    conn: AsyncConnection, now: datetime, limit: datetime, batch: int
) -> int:
    """Remove the end-host parts of snapshots of runs that started before ``limit``.

    A snapshot holds only end-host data its run observed, none seen before
    the run started, so it is dated by ``started_at`` (D9, D13). A run without
    it (``pending``, or interrupted before starting) is dated by its
    ``finished_at``, and one without either by the snapshot's own
    ``created_at``, which is never empty. A run really in progress started
    within the limit, so it is never touched; and the store writes a snapshot
    only in the transaction that closes its run.
    """
    dated = func.coalesce(
        collection_runs.c.started_at,
        collection_runs.c.finished_at,
        evaluation_snapshots.c.created_at,
    )
    purged, last_id = 0, 0
    while True:
        rows = (
            await conn.execute(
                select(evaluation_snapshots.c.id, evaluation_snapshots.c.content)
                .join(collection_runs, collection_runs.c.id == evaluation_snapshots.c.run_id)
                .where(
                    evaluation_snapshots.c.id > last_id,
                    dated < limit,
                    evaluation_snapshots.c.content["host_data_removed_at"].is_(None),
                )
                .order_by(evaluation_snapshots.c.id)
                .limit(batch)
            )
        ).all()
        for row in rows:
            content = purge_snapshot(row.content, now)
            if content is not None:
                await conn.execute(
                    update(evaluation_snapshots)
                    .where(evaluation_snapshots.c.id == row.id)
                    .values(content=content)
                )
                purged += 1
        if len(rows) < batch:
            return purged
        last_id = rows[-1].id


# --- End-host data in a snapshot -------------------------------------------------------


def _values(record: dict[str, Any], group: str) -> dict[str, Any]:
    found = (record.get("groups") or {}).get(group) or {}
    return found.get("values") or {}


def snapshot_managed_macs(content: dict[str, Any]) -> set[str]:
    """Managed MAC addresses, taken from the devices and interfaces of the same snapshot."""
    found: set[str] = set()
    for device in content.get("devices", []):
        chassis = _values(device, "chassis")
        if chassis.get("chassis_id_subtype") == CHASSIS_SUBTYPE_MAC and chassis.get("chassis_id"):
            found.add(str(chassis["chassis_id"]).lower())
        for interface in device.get("interfaces", []):
            mac = _values(interface, "base").get("phys_address")
            if mac:
                found.add(str(mac).lower())
    return found


def _end_host_ip_mac(record: dict[str, Any], managed: set[str]) -> bool:
    entry = _values(record, "entry")
    mac = str(entry.get("mac_address") or "").lower()
    return entry.get("entry_type") in END_HOST_IP_MAC_TYPES and mac not in managed


def _ip_mac_candidate(entry: dict[str, Any]) -> bool:
    """An unanswered candidate taken from an IP-MAC entry: an end host's address."""
    return entry.get("reached_via") == "ip-mac"


def host_data_state(content: dict[str, Any]) -> dict[str, Any]:
    """``host_data`` of a snapshot of any version, decided on its data (D13)."""
    removed_at = content.get("host_data_removed_at")
    if removed_at is not None:
        return {"host_data": "removed", "host_data_removed_at": removed_at}
    managed = snapshot_managed_macs(content)
    held = (
        bool(content.get("host_locations"))
        or any(map(_ip_mac_candidate, content.get("unanswered", [])))
        or any(
            device.get("fdb") or any(_end_host_ip_mac(r, managed) for r in device.get("ip_mac", []))
            for device in content.get("devices", [])
        )
    )
    state: HostDataState = "present" if held else "none_collected"
    return {"host_data": state, "host_data_removed_at": None}


def purge_snapshot(content: dict[str, Any], now: datetime) -> dict[str, Any] | None:
    """The snapshot without its end-host data, or None when it holds none (D9).

    Removes every device's ``fdb``, the top-level ``host_locations`` and the
    end-host entries of every device's ``ip_mac``, and the unanswered
    candidates taken from IP-MAC entries; records
    ``host_data_removed_at``. The schema version and everything else stay.
    """
    if content.get("host_data_removed_at") is not None:
        return None
    if host_data_state(content)["host_data"] != "present":
        return None
    managed = snapshot_managed_macs(content)
    purged = copy.deepcopy(content)
    purged.pop("host_locations", None)
    if "unanswered" in purged:
        purged["unanswered"] = [e for e in purged["unanswered"] if not _ip_mac_candidate(e)]
    for device in purged.get("devices", []):
        device.pop("fdb", None)
        if "ip_mac" in device:
            device["ip_mac"] = [r for r in device["ip_mac"] if not _end_host_ip_mac(r, managed)]
    purged["host_data_removed_at"] = now.isoformat()
    return purged


__all__ = [
    "END_HOST_IP_MAC_TYPES",
    "apply_host_retention",
    "host_data_state",
    "purge_snapshot",
    "snapshot_managed_macs",
]

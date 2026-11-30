# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Topology computed when reading (topology-view spec, add-topology-view D1-D6).

:func:`build` is a pure function from the neighbour view of every device and
the device list to nodes, links and groups. :func:`read_topology` runs it on
one read-only snapshot. Nothing is stored and no SNMP query is sent.

- Nodes (D2): one per managed device; unmanaged remote ends keyed by their
  LLDP chassis or CDP device id (merged by ``topology-same-chassis``, an
  inference), or by their entry when they have no identifier; one ambiguous
  node per entry whose match is a conflict.
- Links (D3): one per adjacency. Confirmed (``topology-mutual-adjacency``,
  inferred) when two managed devices report each other with coherent ports;
  one-sided otherwise, flagged when the two reported each other with other
  ports. The adjacency is observed; the identity of the remote end is
  inferred with the neighbour view's methods.
- Staleness (D4), isolated managed devices (D2) and groups (D5).
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from netscanner.neighbors import DeviceNeighbors, NeighborView, read_all_neighbors
from netscanner.store import reading
from netscanner.store.reading import DeviceSummary
from netscanner.store.registry import Origin, get_method
from netscanner.store.service import Store

SAME_CHASSIS = "topology-same-chassis"
MUTUAL_ADJACENCY = "topology-mutual-adjacency"
GROUP_MIN_MEMBERS = 3  # D5: a pair is as readable unfolded
NEIGHBOR_TABLE_NAMES = {
    "lldp": "LLDP-MIB::lldpRemTable",
    "lldp_man_addr": "LLDP-MIB::lldpRemManAddrTable",
    "cdp": "CISCO-CDP-MIB::cdpCacheTable",
}
# D5: the kind of an unmanaged neighbour, first match wins.
KIND_ORDER: tuple[tuple[str, frozenset[str]], ...] = (
    ("telephone", frozenset({"telephone"})),
    ("wlan_access_point", frozenset({"wlanAccessPoint"})),
    ("router", frozenset({"router"})),
    ("switch", frozenset({"bridge", "switch", "transparentBridge"})),
    ("station", frozenset({"stationOnly", "host"})),
)

NodeKind = Literal["managed", "unmanaged", "ambiguous"]
LinkClass = Literal["confirmed", "one_sided"]


@dataclass(frozen=True)
class EntryRef:
    """One neighbour entry that supports a node or a link."""

    id: int
    device_id: int
    protocol: str
    last_seen_at: datetime | None
    stale: bool
    presence: str | None


@dataclass
class Node:
    id: str
    kind: NodeKind
    device_id: int | None = None
    name: str | None = None
    names: list[str] = field(default_factory=list)
    management_address: str | None = None
    role: str | None = None  # D5 kind of an unmanaged node
    stale: bool = False
    last_seen_at: datetime | None = None
    isolated: bool = False
    neighbor_tables: dict[str, str | None] = field(default_factory=dict)
    identity: dict[str, Any] | None = None
    candidates: list[dict[str, Any]] = field(default_factory=list)
    entries: list[EntryRef] = field(default_factory=list)
    self_reports: list[int] = field(default_factory=list)
    group: str | None = None


@dataclass(frozen=True)
class End:
    node: str
    interface_id: int | None = None
    if_name: str | None = None
    port_id: str | None = None
    port_subtype: str | None = None
    local_port_num: int | None = None
    local_failure: str | None = None


@dataclass
class Link:
    id: str
    link_class: LinkClass
    ends: tuple[End, End]
    entries: list[EntryRef]
    identity: list[dict[str, Any]]
    methods: list[str] = field(default_factory=list)
    mutual_ports_disagree: bool = False
    stale: bool = False
    origin: str = str(Origin.OBSERVED)


@dataclass
class Group:
    id: str
    device_id: int
    kind: str
    members: list[str]
    stale: bool


@dataclass
class Topology:
    nodes: list[Node]
    links: list[Link]
    groups: list[Group]

    @property
    def element_count(self) -> int:
        return len(self.nodes) + len(self.links)


# --- Reading --------------------------------------------------------------------


async def read_topology(store: Store) -> Topology:
    """The topology from one consistent, read-only snapshot (D1)."""
    async with store.engine.connect() as conn:
        await conn.execution_options(isolation_level="REPEATABLE READ")
        now, stale_after = store.clock(), store.stale_after
        views = await read_all_neighbors(conn, now, stale_after)
        total, _ = await reading.list_devices(conn, 1, 0, now, stale_after)
        _, devices = await reading.list_devices(conn, max(total, 1), 0, now, stale_after)
    return build(views, devices)


# --- Building -------------------------------------------------------------------


@dataclass(frozen=True)
class _Report:
    """One entry, seen as an adjacency from its reporting device."""

    view: NeighborView
    device_id: int
    remote: str  # node id
    local: End
    remote_port: str | None
    remote_port_subtype: int | None
    ref: EntryRef

    @property
    def local_key(self) -> tuple[Any, ...]:
        if self.local.interface_id is not None:
            return ("interface", self.local.interface_id)
        return ("port", self.local.local_port_num)


def _entry_ref(view: NeighborView) -> EntryRef:
    entry = view.record.groups.get("entry")
    return EntryRef(
        id=view.record.id,
        device_id=view.record.device_id,
        protocol=view.protocol,
        last_seen_at=entry.last_seen_at if entry else None,
        stale=entry.stale if entry else True,
        presence=entry.presence.state if entry else None,
    )


def _value(view: NeighborView, name: str) -> Any:
    entry = view.record.groups.get("entry")
    return None if entry is None else entry.values.get(name)


def _local_end(view: NeighborView, node: str) -> End:
    port = view.local_port
    local = view.record.groups.get("local_map")
    return End(
        node=node,
        interface_id=port.interface_id,
        if_name=port.if_name,
        port_id=None if local is None else local.values.get("local_port_id"),
        port_subtype=None if local is None else _str(local.values.get("local_port_id_subtype")),
        local_port_num=view.record.key["local_port_num"],
        local_failure=port.failure,
    )


def _str(value: Any) -> str | None:
    return None if value is None else str(value)


def _unmanaged_key(view: NeighborView) -> str:
    chassis = _value(view, "remote_chassis_id")
    if view.protocol == "lldp":
        subtype = _value(view, "remote_chassis_id_subtype")
        if chassis is not None and subtype is not None:
            return f"lldp:{subtype}:{chassis}"
    elif chassis is not None:
        return f"cdp:{chassis}"
    return f"entry:{view.record.id}"


def _kind(capabilities: set[str], retrieved: bool) -> str:
    if not retrieved:
        return "unknown"
    for kind, names in KIND_ORDER:
        if capabilities & names:
            return kind
    return "other"


def _methods(view: NeighborView, device_id: int) -> list[dict[str, Any]]:
    for device in view.match.devices:
        if device.device.id == device_id:
            return [{"method": m.method, "version": m.version} for m in device.methods]
    return []


def build(views: dict[int, DeviceNeighbors], devices: list[DeviceSummary]) -> Topology:
    nodes: dict[str, Node] = {}
    for device in devices:
        system = device.groups.get("system")
        tables = views.get(device.id)
        nodes[f"device:{device.id}"] = Node(
            id=f"device:{device.id}",
            kind="managed",
            device_id=device.id,
            name=None if system is None else system.values.get("sys_name"),
            management_address=device.management_address,
            stale=True if system is None else system.stale,
            last_seen_at=None if system is None else system.last_seen_at,
            neighbor_tables=_table_states(tables),
        )

    reports: list[_Report] = []
    capabilities: dict[str, set[str]] = defaultdict(set)
    retrieved: dict[str, bool] = defaultdict(bool)
    for device_id, view_set in sorted(views.items()):
        reporter = f"device:{device_id}"
        if reporter not in nodes:
            continue  # a device read after the list: next read includes it
        for view in view_set.items:
            ref = _entry_ref(view)
            remote = _remote_node(view, nodes)
            if remote == reporter:
                nodes[reporter].self_reports.append(view.record.id)  # D2: no self-link
                continue
            node = nodes[remote]
            if node.kind != "managed":
                node.entries.append(ref)
                name = _value(view, "remote_sys_name")
                if name and name not in node.names:
                    node.names.append(name)
                if view.capabilities is not None and view.capabilities.names is not None:
                    capabilities[remote] |= set(view.capabilities.names)
                    retrieved[remote] = True
            subtype = _value(view, "remote_port_id_subtype")
            reports.append(
                _Report(
                    view=view,
                    device_id=device_id,
                    remote=remote,
                    local=_local_end(view, reporter),
                    remote_port=_value(view, "remote_port_id"),
                    remote_port_subtype=subtype,
                    ref=ref,
                )
            )

    for node in nodes.values():
        if node.kind == "managed":
            continue
        node.name = node.names[0] if node.names else None
        node.stale = all(e.stale for e in node.entries)
        seen = [e.last_seen_at for e in node.entries if e.last_seen_at is not None]
        node.last_seen_at = max(seen) if seen else None
        if node.kind == "unmanaged":
            node.role = _kind(capabilities[node.id], retrieved[node.id])
            if len(node.entries) > 1 and not node.id.startswith("entry:"):
                node.identity = _support(
                    SAME_CHASSIS, [{"table": "neighbor_entries", "id": e.id} for e in node.entries]
                )

    links = _links(reports, nodes)
    touched = {end.node for link in links for end in link.ends}
    for node in nodes.values():
        node.isolated = node.kind == "managed" and node.id not in touched
    groups = _groups(nodes, links)
    return Topology(
        nodes=sorted(nodes.values(), key=lambda n: n.id),
        links=sorted(links, key=lambda link: link.id),
        groups=groups,
    )


def _table_states(view: DeviceNeighbors | None) -> dict[str, str | None]:
    """The latest outcome of each neighbour table of a device, or None if never queried."""
    states: dict[str, str | None] = {}
    for short, full in NEIGHBOR_TABLE_NAMES.items():
        state = None if view is None else view.tables.get(full)
        states[short] = None if state is None else state.outcome
    return states


def _support(method: str, inputs: list[dict[str, Any]]) -> dict[str, Any]:
    version = get_method(method).version
    return {
        "origin": str(Origin.INFERRED),
        "method": method,
        "version": version,
        "evidence": {"method": method, "version": version, "inputs": inputs},
    }


def _remote_node(view: NeighborView, nodes: dict[str, Node]) -> str:
    """The node a report ends on, created if it is not a managed one (D2)."""
    match = view.match
    if match.status == "linked":
        return f"device:{match.devices[0].device.id}"
    if match.status == "conflict":
        key = f"ambiguous:{view.record.id}"
        nodes[key] = Node(
            id=key,
            kind="ambiguous",
            name=_value(view, "remote_sys_name"),
            candidates=[
                {
                    "device_id": d.device.id,
                    "name": d.device.name,
                    "methods": [{"method": m.method, "version": m.version} for m in d.methods],
                }
                for d in match.devices
            ],
        )
        return key
    key = _unmanaged_key(view)
    nodes.setdefault(key, Node(id=key, kind="unmanaged"))
    return key


# --- Links (D3) ---------------------------------------------------------------------


def _identifies(report: _Report, other: _Report) -> bool:
    """Whether ``report``'s remote port is ``other``'s local port."""
    if report.remote_port is None:
        return False
    local = other.local
    if (
        report.view.protocol == "lldp"
        and other.view.protocol == "lldp"
        and local.port_id is not None
        and report.remote_port == local.port_id
        and (
            report.remote_port_subtype is None
            or local.port_subtype is None
            or str(report.remote_port_subtype) == local.port_subtype
        )
    ):
        return True
    # CDP (either side): the port is reported as the interface name.
    if "cdp" in (report.view.protocol, other.view.protocol):
        return local.if_name is not None and report.remote_port == local.if_name
    return False


def _links(reports: list[_Report], nodes: dict[str, Node]) -> list[Link]:
    # Reports of one adjacency from the same side become one bundle.
    bundles: dict[tuple[Any, ...], list[_Report]] = defaultdict(list)
    for r in reports:
        bundles[(r.device_id, r.local_key, r.remote, r.remote_port)].append(r)
    keys = sorted(bundles, key=lambda k: min(r.ref.id for r in bundles[k]))

    # Bundles by (reporting device, remote node), to find the reverse side.
    by_pair: dict[tuple[int, str], list[tuple[Any, ...]]] = defaultdict(list)
    for key in keys:
        by_pair[(key[0], key[2])].append(key)

    used: set[tuple[Any, ...]] = set()
    links: list[Link] = []
    for key in keys:
        if key in used:
            continue
        a = bundles[key]
        first = a[0]
        if nodes[first.remote].kind == "managed":
            reverse = by_pair.get((_device_of(first.remote), f"device:{first.device_id}"), [])
            partner = next(
                (
                    other
                    for other in reverse
                    if other not in used
                    and any(_identifies(x, y) and _identifies(y, x)
                            for x in a for y in bundles[other])
                ),
                None,
            )  # fmt: skip
            if partner is not None:
                used |= {key, partner}
                links.append(_confirmed(a, bundles[partner]))
                continue
        used.add(key)
        links.append(_one_sided(a))
    # D3: two devices that report each other without coherent ports.
    one_sided = {(link.ends[0].node, link.ends[1].node) for link in links
                 if link.link_class == "one_sided"}  # fmt: skip
    for link in links:
        if link.link_class == "confirmed":
            continue
        reporter, remote = link.ends[0].node, link.ends[1].node
        if nodes[remote].kind != "managed":
            continue
        back = (remote, reporter) in one_sided
        if back:
            link.mutual_ports_disagree = True
    return links


def _device_of(node_id: str) -> int:
    return int(node_id.split(":", 1)[1])


def _link_id(entries: list[EntryRef]) -> str:
    return "link:" + "+".join(str(e.id) for e in sorted(entries, key=lambda e: e.id))


def _identity(bundle: list[_Report], end: int) -> dict[str, Any]:
    """The inferred identity of the remote end of one side's reports."""
    remote = bundle[0].remote
    if remote.startswith("device:"):
        methods: list[dict[str, Any]] = []
        for report in bundle:
            for m in _methods(report.view, _device_of(remote)):
                if m not in methods:
                    methods.append(m)
        return {"end": end, "origin": str(Origin.INFERRED), "status": "linked", "methods": methods}
    if remote.startswith("ambiguous:"):
        return {"end": end, "origin": str(Origin.INFERRED), "status": "conflict", "methods": []}
    return {"end": end, "origin": None, "status": "not_in_inventory", "methods": []}


def _one_sided(bundle: list[_Report]) -> Link:
    first = bundle[0]
    entries = [r.ref for r in bundle]
    subtype = first.remote_port_subtype
    remote = End(node=first.remote, port_id=first.remote_port, port_subtype=_str(subtype))
    return Link(
        id=_link_id(entries),
        link_class="one_sided",
        ends=(first.local, remote),
        entries=entries,
        identity=[_identity(bundle, 1)],
        stale=all(e.stale for e in entries),
    )


def _confirmed(a: list[_Report], b: list[_Report]) -> Link:
    entries = [r.ref for r in (*a, *b)]
    return Link(
        id=_link_id(entries),
        link_class="confirmed",
        ends=(a[0].local, b[0].local),
        entries=entries,
        identity=[_identity(a, 1), _identity(b, 0)],
        methods=[MUTUAL_ADJACENCY],
        stale=all(e.stale for e in entries),
    )


# --- Groups (D5) ----------------------------------------------------------------------


def _groups(nodes: dict[str, Node], links: list[Link]) -> list[Group]:
    devices_of: dict[str, set[str]] = defaultdict(set)
    for link in links:
        a, b = (end.node for end in link.ends)
        devices_of[a].add(b)
        devices_of[b].add(a)
    candidates: dict[tuple[int, str], list[Node]] = defaultdict(list)
    for node in nodes.values():
        if node.kind != "unmanaged":
            continue
        attached = devices_of.get(node.id, set())
        if len(attached) == 1:
            (device,) = attached
            if nodes[device].kind == "managed":
                candidates[(_device_of(device), node.role or "unknown")].append(node)
    groups = []
    for (device_id, kind), members in sorted(candidates.items()):
        if len(members) < GROUP_MIN_MEMBERS:
            continue
        group_id = f"group:{device_id}:{kind}"
        for member in members:
            member.group = group_id
        groups.append(
            Group(
                id=group_id,
                device_id=device_id,
                kind=kind,
                members=sorted(m.id for m in members),
                stale=all(m.stale for m in members),
            )
        )
    return groups

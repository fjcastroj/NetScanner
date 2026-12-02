# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Which datagrams are accepted, and why the others are dropped (design D3, D14).

Applied in order: size, total rate, protocol, then per protocol:

- sFlow v5: agent, agent rate. The agent address in the sFlow header is matched
  with every address the inventory holds for a device (its management address
  and its own address table); the UDP source address decides nothing, and a
  port assigned to another device does not either: the datagram is accepted
  for its agent's device and the mismatch is reported (add-netflow-v5-input D5).
- NetFlow v5: exporter attribution by port assignment or, where enabled, by
  source address (``netscanner.netflow.attribution``), then the same rate per
  exporter device. Its drops carry the protocol ``netflow/5`` and the port.

Pure code: the maps are built from rows the service reads, and time comes from
the caller.

The agent address authenticates nothing: sFlow has no authentication, so
this keeps out what is clearly not ours, never an attacker.
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from netscanner.scope import ScopeError, ScopePolicy
from netscanner.sflow.classify import classify
from netscanner.sflow.decode import Address, peek_agent
from netscanner.store.traffic import AddressRow

if TYPE_CHECKING:
    from netscanner.netflow.attribution import ExporterMap

type DropReason = Literal[
    "too_large",
    "rate_limited",
    "malformed",
    "other_protocol",
    "unknown_agent",
    "ambiguous_agent",
    "unknown_exporter",
    "out_of_scope",
]
AMBIGUOUS = -1


def canonical(address: Address) -> Address:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def is_special(address: Address) -> bool:
    """Addresses many devices hold, which never identify one (D3)."""
    return (
        address.is_loopback
        or address.is_link_local
        or address.is_unspecified
        or address.is_multicast
    )


@dataclass(frozen=True)
class AgentMap:
    owners: dict[Address, int]  # device id, or AMBIGUOUS
    in_scope: frozenset[int]

    def lookup(self, agent: Address) -> int | DropReason:
        agent = canonical(agent)
        if is_special(agent):
            return "unknown_agent"
        owner = self.owners.get(agent)
        if owner is None:
            return "unknown_agent"
        if owner == AMBIGUOUS:
            return "ambiguous_agent"
        if owner not in self.in_scope:
            return "out_of_scope"
        return owner


EMPTY_MAP = AgentMap({}, frozenset())


def build_agent_map(
    rows: Iterable[AddressRow], allowed: Iterable[str], excluded: Iterable[str]
) -> AgentMap:
    """Owner of each address, and the devices in scope by a management address.

    An address reported by two devices in the same latest run is ambiguous;
    reported by several devices in different runs, it belongs to the device
    of the most recent run (rows are never deleted, so an address that moved
    stays on its old device).
    """
    latest: dict[Address, dict[int, int]] = defaultdict(dict)
    management: dict[int, list[Address]] = defaultdict(list)
    for row in rows:
        address = canonical(row.address)
        seen = latest[address]
        seen[row.device_id] = max(seen.get(row.device_id, 0), row.run_id)
        if row.source == "management":
            management[row.device_id].append(address)
    owners: dict[Address, int] = {}
    for address, seen in latest.items():
        if is_special(address):
            continue
        newest = max(seen.values())
        winners = [device for device, run in seen.items() if run == newest]
        owners[address] = winners[0] if len(winners) == 1 else AMBIGUOUS
    try:
        policy: ScopePolicy | None = ScopePolicy.build(list(allowed), list(excluded))
    except ScopeError:
        policy = None  # no allowed range: no device is in scope
    in_scope = frozenset(
        device
        for device, addresses in management.items()
        if policy is not None and any(policy.contains(a) for a in addresses)
    )
    return AgentMap(owners, in_scope)


class TokenBucket:
    """``rate`` tokens per second, holding at most one second of them."""

    __slots__ = ("rate", "tokens", "updated")

    def __init__(self, rate: float, now: float) -> None:
        self.rate = rate
        self.tokens = rate
        self.updated = now

    def take(self, now: float) -> bool:
        self.tokens = min(self.rate, self.tokens + (now - self.updated) * self.rate)
        self.updated = now
        if self.tokens >= 1:
            self.tokens -= 1
            return True
        return False


@dataclass(frozen=True)
class Accepted:
    device_id: int
    agent: Address
    mismatch_port: int | None = None  # sFlow on a port assigned to another device


@dataclass(frozen=True)
class AcceptedNetFlow:
    """A NetFlow v5 datagram and the inferred attribution of its exporter."""

    device_id: int
    exporter: Address
    port: int
    method: str
    evidence: dict[str, Any]


@dataclass(frozen=True)
class Dropped:
    reason: DropReason
    protocol: str = ""  # the label of an other_protocol drop (D14), netflow/5 for NetFlow
    port: int | None = None  # the listen port of a NetFlow drop


MAX_AGENT_BUCKETS = 10_000


class Acceptor:
    def __init__(
        self, *, max_bytes: int, max_rate: float, max_rate_per_agent: float, now: float
    ) -> None:
        self.max_bytes = max_bytes
        self.rate_per_agent = max_rate_per_agent
        self.total = TokenBucket(max_rate, now)
        self.agents: dict[Address, TokenBucket] = {}
        self.exporter_buckets: dict[int, TokenBucket] = {}
        self.map = EMPTY_MAP
        self.exporters: ExporterMap | None = None

    def _bucket(self, buckets: dict, key: object, now: float) -> TokenBucket:
        bucket = buckets.get(key)
        if bucket is None:
            if len(buckets) >= MAX_AGENT_BUCKETS:
                buckets.clear()  # only accepted devices get buckets; bounded anyway
            bucket = buckets[key] = TokenBucket(self.rate_per_agent, now)
        return bucket

    def _netflow(
        self, now: float, port: int | None, source: Address | None
    ) -> AcceptedNetFlow | Dropped:
        from netscanner.netflow.attribution import Attributed  # imports this module

        if self.exporters is None or port is None:
            return Dropped("unknown_exporter", "netflow/5", port)
        found = self.exporters.attribute(port, source)
        if not isinstance(found, Attributed):
            return Dropped(found.reason, "netflow/5", port)
        if not self._bucket(self.exporter_buckets, found.device_id, now).take(now):
            return Dropped("rate_limited", "netflow/5", port)
        return AcceptedNetFlow(found.device_id, found.address, port, found.method, found.evidence)

    def decide(
        self,
        data: bytes,
        now: float,
        *,
        port: int | None = None,
        source: Address | None = None,
    ) -> Accepted | AcceptedNetFlow | Dropped:
        if len(data) > self.max_bytes:
            return Dropped("too_large")
        if not self.total.take(now):
            return Dropped("rate_limited")
        if len(data) < 8:
            return Dropped("malformed")
        label = classify(data)
        if label == "netflow/5":
            return self._netflow(now, port, source)
        if label != "sflow/5":
            return Dropped("other_protocol", label)
        agent = peek_agent(data)
        if agent is None:
            return Dropped("malformed")
        found = self.map.lookup(agent)
        if isinstance(found, str):
            return Dropped(found)
        agent = canonical(agent)
        if not self._bucket(self.agents, agent, now).take(now):
            return Dropped("rate_limited")
        assigned = self.exporters.assigned(port) if self.exporters and port else None
        mismatch = port if assigned is not None and assigned != found else None
        return Accepted(found, agent, mismatch)

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Host location (add-host-location D7, D17): the pure function, without a database."""

from __future__ import annotations

import itertools
import json
from datetime import UTC, datetime, timedelta

import pytest

from netscanner.hosts.location import Location, Sighting, locate
from netscanner.hosts.roles import PortRole
from netscanner.store.evidence import MAX_EVIDENCE_BYTES

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=UTC)
STALE = timedelta(days=7)
A, B = 1, 2
ROLES = {
    "access": PortRole("access"),
    "infrastructure": PortRole("infrastructure"),
    "unknown": PortRole("unknown", reason="no_interface"),
}
_ids = itertools.count(1)


def sighting(
    device: int = A,
    port: int | None = 10,
    role: str = "access",
    *,
    vlan: int | None = 10,
    confirmed: bool = True,
    attempt: str = "complete",
    run: int = 5,
    age: timedelta = timedelta(hours=1),
    stack_failure: str | None = None,
    bridge_port: int = 1,
) -> Sighting:
    return Sighting(
        entry_id=next(_ids),
        device_id=device,
        device_name=f"sw-{device}",
        bridge_port=bridge_port,
        bridge_interface_name=None if port is None else f"ge-0/0/{port}.0",
        port_interface_id=port,
        port_name=None if port is None else f"ge-0/0/{port}",
        vlan_id=vlan,
        stack_failure=stack_failure,
        first_seen_at=NOW - age - timedelta(days=1),
        last_seen_at=NOW - age,
        role=ROLES[role],
        confirmed=confirmed,
        attempt_status=attempt if not confirmed else "complete",
        confirmed_run_id=run,
    )


def where(*sightings: Sighting, unconfirmed_devices: tuple[int, ...] = ()) -> Location:
    return locate(
        list(sightings), unconfirmed_devices=unconfirmed_devices, now=NOW, stale_after=STALE
    )


def ports(location: Location) -> list[tuple[int, str | None]]:
    return [(c.device_id, c.port_name) for c in location.candidates]


# --- Each row of the D7 table ------------------------------------------------------------


def test_single_access_port_is_direct() -> None:
    location = where(sighting(), sighting(B, 23, "infrastructure"))
    assert (location.kind, location.reason, location.method) == (
        "direct",
        "single_access_port",
        "host-location-access-port",
    )
    assert ports(location) == [(A, "ge-0/0/10")]
    assert location.origin == "inferred" and location.flags == ()
    # The infrastructure sighting is part of the evidence (the path).
    snapshots = [i["snapshot"] for i in location.evidence["inputs"]]
    assert {s["role"] for s in snapshots} == {"access", "infrastructure"}
    assert all(i["table"] == "fdb_entries" for i in location.evidence["inputs"])


def test_two_access_ports() -> None:
    location = where(sighting(port=10, vlan=20), sighting(port=21, vlan=10))
    assert (location.kind, location.reason) == ("probable", "multiple_access_ports")
    assert [(c.port_name, c.vlans) for c in location.candidates] == [
        ("ge-0/0/10", (20,)),
        ("ge-0/0/21", (10,)),
    ]


def test_only_infrastructure_ports() -> None:
    location = where(sighting(port=23, role="infrastructure"))
    assert (location.kind, location.reason, location.method) == (
        "probable",
        "only_infrastructure_ports",
        "host-location-candidates",
    )
    assert ports(location) == [(A, "ge-0/0/23")]


def test_unknown_port() -> None:
    location = where(sighting(port=None, role="unknown"), sighting(B, 23, "infrastructure"))
    assert (location.kind, location.reason) == ("probable", "port_unknown")
    assert [c.role for c in location.candidates] == ["unknown"]


def test_single_access_port_and_an_unknown_one() -> None:
    location = where(sighting(), sighting(B, None, "unknown"))
    assert (location.kind, location.reason) == ("probable", "port_unknown")
    assert {c.role for c in location.candidates} == {"access", "unknown"}


def test_no_confirmed_sighting() -> None:
    location = where(sighting(confirmed=False, attempt="no_response"), unconfirmed_devices=(A,))
    assert (location.kind, location.reason, location.method) == (
        "not_located",
        "no_confirmed_sighting",
        None,
    )
    assert location.origin == "inferred"
    assert [s.attempt_status for s in location.unconfirmed] == ["no_response"]


def test_no_sighting_at_all() -> None:
    location = where()
    assert (location.kind, location.reason, location.candidates) == (
        "not_located",
        "no_current_sighting",
        (),
    )


# --- Ports compared after the translation -------------------------------------------------


def test_same_port_in_two_vlans_is_direct() -> None:
    location = where(sighting(vlan=10), sighting(vlan=20, bridge_port=2))
    assert (location.kind, location.reason) == ("direct", "single_access_port")
    [candidate] = location.candidates
    assert candidate.vlans == (10, 20)


def test_two_logical_units_of_one_physical_port() -> None:
    location = where(sighting(port=10, bridge_port=3), sighting(port=10, bridge_port=4))
    assert location.kind == "direct" and len(location.candidates) == 1
    assert len(location.candidates[0].entry_ids) == 2


# --- Unconfirmed sightings (D17) --------------------------------------------------------------


def test_one_switch_confirmed_and_another_no_response() -> None:
    location = where(
        sighting(A, 10),
        sighting(B, 23, "infrastructure", confirmed=False, attempt="no_response"),
        unconfirmed_devices=(B,),
    )
    assert (location.kind, location.reason) == ("direct", "single_access_port")
    assert location.flags == ("unconfirmed_devices",) and location.unconfirmed_devices == (B,)


@pytest.mark.parametrize("role", ["access", "unknown"])
def test_unconfirmed_alternative(role: str) -> None:
    alternative = sighting(B, 5, role, confirmed=False, attempt="no_response")
    location = where(sighting(A, 10), alternative, unconfirmed_devices=(B,))
    assert (location.kind, location.reason, location.method) == (
        "probable",
        "unconfirmed_alternative",
        "host-location-candidates",
    )
    assert ports(location) == [(A, "ge-0/0/10")]
    [apart] = location.unconfirmed_candidates
    assert (apart.device_id, apart.unconfirmed, apart.reason, apart.role) == (
        B,
        True,
        "no_response",
        role,
    )
    assert "unconfirmed_devices" in location.flags


def test_unconfirmed_sighting_on_an_infrastructure_port() -> None:
    other = sighting(B, 23, "infrastructure", confirmed=False, attempt="partial")
    location = where(sighting(A, 10), other, unconfirmed_devices=(B,))
    assert (location.kind, location.reason) == ("direct", "single_access_port")
    assert location.unconfirmed == (other,) and location.unconfirmed_candidates == ()
    assert location.flags == ("unconfirmed_devices",)


def test_unconfirmed_device_that_never_saw_the_host() -> None:
    location = where(sighting(A, 10), unconfirmed_devices=(B,))
    assert (location.kind, location.unconfirmed) == ("direct", ())
    assert location.unconfirmed_devices == (B,)


def test_probable_location_keeps_its_reason_and_lists_the_alternative() -> None:
    location = where(
        sighting(A, 23, "infrastructure"),
        sighting(B, 5, confirmed=False, attempt="error"),
        unconfirmed_devices=(B,),
    )
    assert (location.kind, location.reason) == ("probable", "only_infrastructure_ports")
    assert [c.device_id for c in location.unconfirmed_candidates] == [B]


def test_device_that_never_had_a_complete_attempt() -> None:
    # The inventory gives such a device no sighting and keeps it out of
    # unconfirmed_devices; the location is then decided by the others alone.
    location = where(sighting(A, 10))
    assert (location.kind, location.flags) == ("direct", ())


def test_switch_skipped_by_the_budget() -> None:
    skipped = sighting(confirmed=False, attempt="skipped")
    location = where(skipped, unconfirmed_devices=(A,))
    assert (location.kind, location.reason) == ("not_located", "no_confirmed_sighting")
    assert [s.attempt_status for s in location.unconfirmed] == ["skipped"]


def test_partial_attempt_that_refreshed_the_entry() -> None:
    refreshed = sighting(confirmed=False, attempt="partial", age=timedelta(minutes=1))
    location = where(refreshed, unconfirmed_devices=(A,))
    assert location.kind == "not_located" and location.unconfirmed == (refreshed,)


def test_entry_not_stale_but_not_confirmed() -> None:
    recent = sighting(confirmed=False, attempt="no_response", age=timedelta(days=2))
    location = where(recent, unconfirmed_devices=(A,))
    assert (location.kind, location.reason) == ("not_located", "no_confirmed_sighting")


# --- Flags -------------------------------------------------------------------------------------


def test_confirmed_sightings_from_different_runs() -> None:
    location = where(sighting(A, 10, run=12), sighting(B, 23, "infrastructure", run=10))
    assert location.kind == "direct" and location.flags == ("mixed_runs",)


def test_stack_unverified() -> None:
    location = where(sighting(stack_failure="stack_table_unavailable"))
    assert location.kind == "direct" and location.flags == ("stack_unverified",)
    assert location.evidence["inputs"][0]["snapshot"]["stack_failure"] == "stack_table_unavailable"


def test_stale() -> None:
    location = where(sighting(age=timedelta(days=8)))
    assert "stale" in location.flags and location.age == timedelta(days=8)


def size(evidence: dict) -> int:
    return len(json.dumps(evidence, separators=(",", ":")).encode())


def listed(location: Location) -> list[tuple[bool, str]]:
    return [
        (i["snapshot"]["confirmed"], i["snapshot"]["role"]) for i in location.evidence["inputs"]
    ]


def test_many_infrastructure_sightings_keep_the_access_one_first() -> None:
    path = [sighting(B, p, "infrastructure", bridge_port=p) for p in range(100, 150)]
    location = where(*path, sighting(A, 10))
    assert (location.kind, location.reason) == ("direct", "single_access_port")
    assert listed(location)[0] == (True, "access")
    evidence = location.evidence
    assert evidence["truncated"] is True
    assert evidence["omitted"]["decisive"] == 0
    assert evidence["omitted"]["path"] == 50 - (len(evidence["inputs"]) - 1)
    assert size(evidence) <= MAX_EVIDENCE_BYTES and len(evidence["inputs"]) <= 64


def test_forty_access_ports_are_all_candidates() -> None:
    location = where(*(sighting(A, p, bridge_port=p) for p in range(1, 41)))
    assert (location.kind, location.reason) == ("probable", "multiple_access_ports")
    assert len(location.candidates) == 40  # classification used all of them
    assert size(location.evidence) <= MAX_EVIDENCE_BYTES


def test_evidence_cut_by_its_serialized_size() -> None:
    location = where(*(sighting(A, p, bridge_port=p) for p in range(1, 61)))
    assert len(location.candidates) == 60
    evidence = location.evidence
    shown = len(evidence["inputs"])
    # Fewer than the 64-input limit: the 16 KiB size is what cut it.
    assert evidence["truncated"] is True and shown < 60
    assert evidence["omitted"] == {
        "decisive": 60 - shown,
        "alternatives": 0,
        "path": 0,
        "unconfirmed_path": 0,
    }
    assert size(evidence) <= MAX_EVIDENCE_BYTES


def test_unconfirmed_alternative_listed_before_the_path() -> None:
    path = [sighting(B, p, "infrastructure", bridge_port=p) for p in range(100, 150)]
    alternative = sighting(2 + 1, 5, confirmed=False, attempt="no_response")
    location = where(*path, alternative, sighting(A, 10), unconfirmed_devices=(3,))
    assert location.reason == "unconfirmed_alternative"
    assert listed(location)[:2] == [(True, "access"), (False, "access")]
    assert location.evidence["omitted"]["alternatives"] == 0
    assert size(location.evidence) <= MAX_EVIDENCE_BYTES


def test_evidence_order_is_deterministic() -> None:
    items = [sighting(B, p, "infrastructure", bridge_port=p) for p in range(100, 160)]
    items.append(sighting(A, 10))
    assert where(*items).evidence == where(*reversed(items)).evidence


def test_evidence_not_truncated() -> None:
    evidence = where(sighting()).evidence
    assert (evidence["truncated"], set(evidence["omitted"].values())) == (False, {0})

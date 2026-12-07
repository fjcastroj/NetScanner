# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Host locations in evaluation snapshots (add-host-location D9, D13), without a database.

A snapshot lists only the sightings its run observed. The kind, reason and
flags stay those of the live view, computed with every sighting; what is not
listed is counted per reason.
"""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

from netscanner.hosts.inventory import Host
from netscanner.hosts.location import Sighting
from netscanner.hosts.snapshot import location_document
from netscanner.store.evidence import MAX_EVIDENCE_BYTES

from .test_host_location import NOW, B, sighting, where

HOST = "02:00:00:00:00:10"
RETENTION = timedelta(days=30)
SINCE = NOW - timedelta(hours=2)  # the run's start
LIMIT = NOW - RETENTION
CURRENT = timedelta(hours=1)  # observed by the run
EARLIER = timedelta(days=3)  # observed by an earlier run, within the retention
EXPIRED = timedelta(days=40)  # past the retention


def host(*sightings: Sighting, unconfirmed_devices: tuple[int, ...] = ()) -> Host:
    location = where(*sightings, unconfirmed_devices=unconfirmed_devices)
    return Host(
        mac=HOST,
        addresses=(),
        vlans=(),
        first_seen_at=min(s.first_seen_at for s in sightings),
        last_seen_at=max(s.last_seen_at for s in sightings),
        location=location,
        sightings=tuple(sightings),
        history=(),
    )


def document(h: Host) -> dict[str, Any]:
    doc = location_document(h, since=SINCE, limit=LIMIT)
    assert doc is not None
    return doc


def entry_ids(doc: dict[str, Any]) -> set[int]:
    """Every forwarding entry the document refers to, wherever it appears."""
    ids = {s["entry_id"] for s in doc["sightings"]}
    for c in doc["candidates"] + doc["unconfirmed_candidates"]:
        ids |= set(c["entry_ids"])
    if doc["evidence"]:
        ids |= {i["id"] for i in doc["evidence"]["inputs"]}
    return ids


def classification(doc_or_host: dict[str, Any] | Host) -> tuple[Any, ...]:
    if isinstance(doc_or_host, Host):
        loc = doc_or_host.location
        return loc.kind, loc.reason, list(loc.flags), list(loc.unconfirmed_devices)
    d = doc_or_host
    return d["kind"], d["reason"], d["flags"], d["unconfirmed_devices"]


def test_host_not_observed_by_the_run_is_left_out() -> None:
    h = host(sighting(age=EARLIER), sighting(B, 23, "infrastructure", age=EXPIRED))
    assert h.location.kind == "direct"  # the live view still locates it
    assert location_document(h, since=SINCE, limit=LIMIT) is None


def test_mixed_runs_keeps_the_live_classification_without_earlier_sightings() -> None:
    # The access port was confirmed by an earlier run; the run saw only the path.
    earlier = sighting(age=EARLIER, run=4)
    path = sighting(B, 23, "infrastructure", age=CURRENT, run=5)
    h = host(earlier, path)
    doc = document(h)
    assert classification(doc) == classification(h) == ("direct", "single_access_port",
                                                         ["mixed_runs"], [])  # fmt: skip
    assert entry_ids(doc) == {path.entry_id}
    assert doc["candidates"] == []  # the access port was not observed by the run
    assert doc["omitted_sightings"] == {"previous_run": 1, "retention_expired": 0}
    assert earlier.last_seen_at.isoformat() not in json.dumps(doc, default=str)


def test_unconfirmed_alternative_keeps_the_live_classification() -> None:
    access = sighting(age=CURRENT)
    alternative = sighting(B, 7, "access", confirmed=False, attempt="no_response", age=EARLIER)
    h = host(access, alternative, unconfirmed_devices=(B,))
    doc = document(h)
    assert classification(doc) == classification(h) == (
        "probable", "unconfirmed_alternative", ["unconfirmed_devices"], [B]
    )  # fmt: skip
    assert h.location.unconfirmed_candidates and doc["unconfirmed_candidates"] == []
    assert entry_ids(doc) == {access.entry_id}
    assert [c["entry_ids"] for c in doc["candidates"]] == [[access.entry_id]]
    assert doc["evidence"]["omitted_by_reason"] == {
        "evidence_limit": 0,
        "previous_run": 1,
        "retention_expired": 0,
    }
    assert doc["evidence"]["truncated"] is True


def test_the_three_reasons_of_omission() -> None:
    access = sighting(age=CURRENT)
    # More path sightings observed by the run than the evidence can list.
    path = [sighting(B, 100 + i, "infrastructure", age=CURRENT, bridge_port=i) for i in range(70)]
    earlier = [sighting(B, 300 + i, "infrastructure", age=EARLIER) for i in range(2)]
    expired = [sighting(B, 400 + i, "infrastructure", age=EXPIRED) for i in range(3)]
    h = host(access, *path, *earlier, *expired)
    doc = document(h)
    evidence = doc["evidence"]
    assert len(doc["sightings"]) == 71  # every sighting observed by the run is listed
    assert doc["omitted_sightings"] == {"previous_run": 2, "retention_expired": 3}
    reasons = evidence["omitted_by_reason"]
    assert reasons["previous_run"] == 2 and reasons["retention_expired"] == 3
    assert reasons["evidence_limit"] == 71 - len(evidence["inputs"]) > 0
    assert sum(evidence["omitted"].values()) == reasons["evidence_limit"]
    assert evidence["inputs"][0]["id"] == access.entry_id  # the decisive one first
    assert evidence["truncated"] is True
    assert len(json.dumps(evidence, separators=(",", ":")).encode()) <= MAX_EVIDENCE_BYTES
    assert entry_ids(doc) <= {s.entry_id for s in (access, *path)}


def test_nothing_omitted_when_every_sighting_was_observed() -> None:
    doc = document(host(sighting(age=CURRENT), sighting(B, 23, "infrastructure", age=CURRENT)))
    assert doc["omitted_sightings"] == {"previous_run": 0, "retention_expired": 0}
    assert doc["evidence"]["truncated"] is False
    assert doc["evidence"]["omitted_by_reason"] == {
        "evidence_limit": 0,
        "previous_run": 0,
        "retention_expired": 0,
    }

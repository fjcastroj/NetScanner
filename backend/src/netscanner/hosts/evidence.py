# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Evidence of port roles and locations within the store's limits (add-host-location D6, D7).

Classification always uses every sighting and signal; only the evidence is
bounded. Inputs are listed in a fixed order of groups, the decisive ones
first, until the input limit or the serialized size limit (16 KiB, counted
on the final document) is reached. The evidence then says it is truncated
and how many inputs of each group were left out. Inputs left out before
listing (an evaluation snapshot leaves out sightings of earlier runs and
expired ones, add-host-location D13) are counted apart, per reason, in
``omitted_by_reason`` beside ``evidence_limit``.
"""

from __future__ import annotations

import json
from typing import Any

from netscanner.store.evidence import MAX_EVIDENCE_BYTES, RecordInput, build_evidence
from netscanner.store.registry import Origin, get_method

MAX_INPUTS = 64  # the store's limit per evidence document


def _size(document: dict[str, Any]) -> int:
    return len(json.dumps(document, separators=(",", ":")).encode())


def bounded_evidence(
    method: str,
    groups: list[tuple[str, list[RecordInput]]],
    extra: dict[str, Any] | None = None,
    excluded: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Validated inferred evidence with the inputs of ``groups``, in order.

    ``groups`` is a list of (name, inputs) already in their listing order;
    the first input of the first group must carry a snapshot. The result
    holds ``truncated`` and ``omitted`` (inputs left out per group name) and
    its serialized size never exceeds ``MAX_EVIDENCE_BYTES``. ``excluded``
    counts inputs left out before listing, per reason; they also make the
    evidence ``truncated``.
    """
    ordered = [(name, i) for name, inputs in groups for i in inputs]
    names = [name for name, _ in groups]
    version = get_method(method).version

    def document(chosen: list[tuple[str, RecordInput]]) -> dict[str, Any]:
        omitted = dict.fromkeys(names, 0)
        for name, _ in ordered[len(chosen) :]:
            omitted[name] += 1
        by_reason = {"evidence_limit": len(ordered) - len(chosen), **(excluded or {})}
        return {
            "method": method,
            "method_version": version,
            "inputs": [i.model_dump(mode="json", exclude_none=True) for _, i in chosen],
            **(extra or {}),
            "truncated": any(by_reason.values()),
            "omitted": omitted,
            "omitted_by_reason": by_reason,
        }

    chosen: list[tuple[str, RecordInput]] = []
    for item in ordered:
        if len(chosen) == MAX_INPUTS or _size(document([*chosen, item])) > MAX_EVIDENCE_BYTES:
            break
        chosen.append(item)
    # Validates format, method, origin and the snapshot rule of inferred data.
    build_evidence(method, Origin.INFERRED, [i for _, i in chosen])
    return document(chosen)

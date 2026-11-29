# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The rate series of one interface, with the flags of agent restarts (D8, D9).

Samples of an interface taken at or after a restart of its device are
flagged ``mapping_not_verified`` while the restart is unverified, and
``mapping_changed`` once it was checked and the interface ended as changed;
an interface that ended as ``same`` loses the flag. Only interfaces copied in
the restart record (actively selected when it was detected) are affected.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from typing import Any

from netscanner.polling.rates import RateGap, RatePoint, Sample, rate_series
from netscanner.store.service import Store

SAMPLE_FIELDS = (
    "sys_uptime",
    "in_octets",
    "out_octets",
    "in_errors",
    "out_errors",
    "in_discards",
    "out_discards",
    "discontinuity_time",
    "speed_bps",
    "if_type",
)


def mapping_flag(
    interface_id: int, sampled_at: datetime, restarts: Iterable[dict[str, Any]]
) -> str | None:
    flag = None
    for restart in restarts:
        if sampled_at < restart["detected_at"]:
            continue
        copied = {c["interface_id"] for c in restart["interfaces"]}
        if interface_id not in copied:
            continue
        if restart["results"] is None:
            return "mapping_not_verified"
        if restart["results"].get(str(interface_id)) == "changed":
            flag = "mapping_changed"
    return flag


def to_sample(row: dict[str, Any], restarts: list[dict[str, Any]]) -> Sample:
    values = {name: (int(row[name]) if row[name] is not None else None) for name in SAMPLE_FIELDS}
    return Sample(
        id=row["id"],
        query_id=row["query_id"],
        selection_id=row["selection_id"],
        sampled_at=row["sampled_at"],
        counter_width=row["counter_width"],
        status=row["status"],
        mapping=mapping_flag(row["interface_id"], row["sampled_at"], restarts),
        **values,
    )


async def interface_series(
    store: Store, interface_id: int, device_id: int, since: datetime, until: datetime
) -> list[RatePoint | RateGap]:
    rows = await store.interface_samples(interface_id, since, until)
    restarts = await store.device_restarts(device_id)
    return rate_series(to_sample(row, restarts) for row in rows)

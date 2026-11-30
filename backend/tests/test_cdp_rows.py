# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""CDP cache rows for the store, management address included (add-device-neighbors D5)."""

from __future__ import annotations

from typing import Any

from netscanner.discovery import cdp
from netscanner.snmp import TableResult
from netscanner.store.registry import Outcome

COLUMNS = (
    "cdpCacheAddressType",
    "cdpCacheAddress",
    "cdpCacheDeviceId",
    "cdpCacheDevicePort",
    "cdpCacheCapabilities",
)


def cache(rows: dict[tuple[int, ...], dict[str, Any]], *, complete: bool = True) -> TableResult:
    return TableResult(
        mib_object="CISCO-CDP-MIB::cdpCacheTable",
        outcome=Outcome.OK if complete else Outcome.PARTIAL,
        complete=complete,
        columns=COLUMNS,
        rows=rows,
    )


def by_key(result: TableResult) -> dict[tuple[int, int], dict[str, Any]]:
    return {(r["local_port_num"], r["remote_index"]): r for r in cdp.neighbor_rows(result)}


def test_ipv4_address_becomes_the_management_address() -> None:
    rows = by_key(
        cache({(10, 1): {"cdpCacheAddressType": 1, "cdpCacheAddress": bytes([192, 0, 2, 20])}})
    )
    assert rows[(10, 1)]["man_addresses"] == ["192.0.2.20"]


def test_row_without_address_columns_in_a_complete_walk_is_a_confirmed_absence() -> None:
    rows = by_key(cache({(10, 1): {"cdpCacheDeviceId": b"lab-sw-03"}}))
    assert "man_addresses" in rows[(10, 1)] and rows[(10, 1)]["man_addresses"] is None


def test_address_of_another_type_stays_unknown() -> None:
    other = {"cdpCacheAddressType": 20, "cdpCacheAddress": bytes(16)}
    short = {"cdpCacheAddressType": 1, "cdpCacheAddress": bytes([192, 0, 2])}
    rows = by_key(cache({(10, 1): other, (10, 2): short}))
    assert "man_addresses" not in rows[(10, 1)]
    assert "man_addresses" not in rows[(10, 2)]
    assert list(cdp.addresses(cache({(10, 1): other, (10, 2): short}))) == []


def test_partial_walk_without_address_columns_retrieves_nothing() -> None:
    rows = by_key(cache({(10, 1): {"cdpCacheDeviceId": b"lab-sw-03"}}, complete=False))
    assert "man_addresses" not in rows[(10, 1)]


def test_candidates_follow_the_same_rule() -> None:
    result = cache(
        {
            (10, 1): {"cdpCacheAddressType": 1, "cdpCacheAddress": bytes([192, 0, 2, 20])},
            (11, 1): {"cdpCacheDeviceId": b"lab-sw-04"},
        }
    )
    assert list(cdp.addresses(result)) == ["192.0.2.20"]

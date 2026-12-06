# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Forwarding-table row builders and translations (add-host-location D3, D16).

MAC addresses are locally administered (02:...) and interface numbers follow
the synthetic lab switch: bridge port n is ifIndex 500 + n, 550 is the logical
unit ge-0/0/23.0 and 560 the aggregate ae0.
"""

from __future__ import annotations

from typing import Any

import pytest

from netscanner.discovery import mapping
from netscanner.snmp import TableResult
from netscanner.snmp.tables import get_table
from netscanner.store.observations import (
    IF_TYPE_LAG,
    StackRow,
    Translation,
    VlanRow,
    translate_port,
    translate_stack,
    translate_vlan,
)
from netscanner.store.registry import Outcome

MAC = (2, 0, 0, 0, 0, 0x10)


def _table(
    mib_object: str,
    rows: dict[tuple[int, ...], dict[str, Any]],
    *,
    complete: bool = True,
    columns: tuple[str, ...] | None = None,
) -> TableResult:
    return TableResult(
        mib_object=mib_object,
        outcome=Outcome.OK if complete else Outcome.PARTIAL,
        complete=complete,
        columns=columns or tuple(get_table(mib_object).columns),
        rows=rows,
    )


# --- Row builders (task 4.1) ------------------------------------------------


def test_dot1q_fdb_rows() -> None:
    result = _table(
        "Q-BRIDGE-MIB::dot1qTpFdbTable",
        {
            (3, *MAC): {"dot1qTpFdbPort": 5, "dot1qTpFdbStatus": 3},
            (3, 2, 0, 0, 0): {"dot1qTpFdbPort": 5, "dot1qTpFdbStatus": 3},  # short index
            (3, *MAC, 1): {"dot1qTpFdbPort": 5, "dot1qTpFdbStatus": 3},  # long index
            (3, 2, 0, 0, 0, 0, 256): {"dot1qTpFdbPort": 5, "dot1qTpFdbStatus": 3},  # not an octet
        },
    )
    assert list(mapping.dot1q_fdb_rows(result)) == [
        {"fdb_id": 3, "mac_address": "02:00:00:00:00:10", "bridge_port": 5, "status": 3}
    ]


def test_dot1d_fdb_rows_have_no_filtering_database() -> None:
    result = _table(
        "BRIDGE-MIB::dot1dTpFdbTable",
        {
            MAC: {"dot1dTpFdbAddress": bytes(MAC), "dot1dTpFdbPort": 7, "dot1dTpFdbStatus": 4},
            (2, 0, 0, 0, 0): {"dot1dTpFdbPort": 7, "dot1dTpFdbStatus": 3},
        },
    )
    assert list(mapping.dot1d_fdb_rows(result)) == [
        {"mac_address": "02:00:00:00:00:10", "bridge_port": 7, "status": 4}
    ]


@pytest.mark.parametrize(
    ("complete", "expected"),
    [
        # A complete walk reports a missing column as absent...
        (True, {"fdb_id": 3, "mac_address": "02:00:00:00:00:10", "bridge_port": None, "status": 3}),
        # ...a partial one as not retrieved.
        (False, {"fdb_id": 3, "mac_address": "02:00:00:00:00:10", "status": 3}),
    ],
)
def test_fdb_rows_with_a_missing_column(complete: bool, expected: dict[str, Any]) -> None:
    result = _table(
        "Q-BRIDGE-MIB::dot1qTpFdbTable",
        {(3, *MAC): {"dot1qTpFdbStatus": 3}},
        complete=complete,
        columns=("dot1qTpFdbPort", "dot1qTpFdbStatus"),
    )
    assert list(mapping.dot1q_fdb_rows(result)) == [expected]


def test_bridge_port_rows() -> None:
    result = _table(
        "BRIDGE-MIB::dot1dBasePortTable",
        {(24,): {"dot1dBasePortIfIndex": 550}, (25,): {}, (1, 2): {"dot1dBasePortIfIndex": 9}},
        columns=("dot1dBasePortIfIndex",),
    )
    assert list(mapping.bridge_port_rows(result)) == [
        {"bridge_port": 24, "if_index": 550},
        {"bridge_port": 25, "if_index": None},
    ]


def test_if_stack_rows_keep_every_status_and_layer() -> None:
    rows = {
        (550, 524): {"ifStackStatus": 1},  # active
        (560, 525): {"ifStackStatus": 2},  # notInService
        (560, 526): {"ifStackStatus": 3},  # notReady
        (570, 571): {"ifStackStatus": 9},  # not a RowStatus value
        (0, 550): {"ifStackStatus": 1},  # higher layer 0
        (524, 0): {"ifStackStatus": 1},  # lower layer 0
        (580, 581): {},  # missing column
        (550,): {"ifStackStatus": 1},  # short index
    }
    result = _table("IF-MIB::ifStackTable", rows, columns=("ifStackStatus",))
    assert list(mapping.if_stack_rows(result)) == [
        {"higher_layer": 550, "lower_layer": 524, "status": 1},
        {"higher_layer": 560, "lower_layer": 525, "status": 2},
        {"higher_layer": 560, "lower_layer": 526, "status": 3},
        {"higher_layer": 570, "lower_layer": 571, "status": 9},
        {"higher_layer": 0, "lower_layer": 550, "status": 1},
        {"higher_layer": 524, "lower_layer": 0, "status": 1},
        {"higher_layer": 580, "lower_layer": 581, "status": None},
    ]


def test_if_stack_rows_of_a_partial_walk() -> None:
    result = _table(
        "IF-MIB::ifStackTable",
        {(550, 524): {"ifStackStatus": 1}, (560, 525): {}},
        complete=False,
        columns=("ifStackStatus",),
    )
    assert list(mapping.if_stack_rows(result)) == [
        {"higher_layer": 550, "lower_layer": 524, "status": 1},
        {"higher_layer": 560, "lower_layer": 525},
    ]


def test_vlan_current_rows_under_several_time_marks() -> None:
    """dot1qVlanTimeMark is a TimeFilter (RFC 4363, RFC 2021): the same VLAN
    may be returned under several marks; the mark dates nothing and is dropped."""
    result = _table(
        "Q-BRIDGE-MIB::dot1qVlanCurrentTable",
        {(0, 10): {"dot1qVlanFdbId": 3}, (4500, 10): {"dot1qVlanFdbId": 3}},
        columns=("dot1qVlanFdbId",),
    )
    rows = list(mapping.vlan_current_rows(result))
    assert rows == [{"vlan_id": 10, "fdb_id": 3}, {"vlan_id": 10, "fdb_id": 3}]
    assert all("time_mark" not in row for row in rows)


def test_vlan_current_rows_drop_the_time_mark() -> None:
    result = _table(
        "Q-BRIDGE-MIB::dot1qVlanCurrentTable",
        {(0, 10): {"dot1qVlanFdbId": 3}, (0, 20): {}, (20,): {"dot1qVlanFdbId": 4}},
        columns=("dot1qVlanFdbId",),
    )
    assert list(mapping.vlan_current_rows(result)) == [
        {"vlan_id": 10, "fdb_id": 3},
        {"vlan_id": 20, "fdb_id": None},
    ]


# --- Port and VLAN translations ---------------------------------------------


@pytest.mark.parametrize(
    ("bridge_port", "expected"),
    [
        (0, Translation(None, "bridge_port_zero")),
        (9, Translation(None, "bridge_port_not_mapped")),  # no row
        (8, Translation(None, "bridge_port_not_mapped")),  # a row without ifIndex
        (7, Translation(None, "bridge_port_not_mapped")),  # ifIndex 0
        (6, Translation(999, "interface_unknown")),
        (1, Translation(501)),
    ],
)
def test_translate_port(bridge_port: int, expected: Translation) -> None:
    bridge_ports = {1: 501, 6: 999, 7: 0, 8: None}
    assert translate_port(bridge_port, bridge_ports, {501: object()}) == expected


VLANS = [
    VlanRow(vlan_id=10, fdb_id=3),
    VlanRow(vlan_id=20, fdb_id=4),
    VlanRow(vlan_id=30, fdb_id=4),
]


@pytest.mark.parametrize(
    ("fdb_id", "vlans", "complete", "expected"),
    [
        (3, VLANS, True, Translation(10)),
        (None, VLANS, True, Translation(None, "bridge_mib")),
        (5, VLANS, True, Translation(None, "fdb_id_not_mapped")),
        (4, VLANS, True, Translation(None, "fdb_id_shared")),
        (3, None, False, Translation(None, "vlan_table_unavailable")),
        # An incomplete table never gives a VLAN or a "not mapped" verdict...
        (3, VLANS, False, Translation(None, "vlan_table_unavailable")),
        (5, VLANS, False, Translation(None, "vlan_table_unavailable")),
        # ...but sharing it already shows is certain.
        (4, VLANS, False, Translation(None, "fdb_id_shared")),
        # The same association repeated (another time mark) is one association.
        (3, [*VLANS, VlanRow(vlan_id=10, fdb_id=3)], True, Translation(10)),
        # The same VLAN with two filtering databases contradicts the table.
        (
            3,
            [*VLANS, VlanRow(vlan_id=20, fdb_id=3)],
            True,
            Translation(None, "vlan_table_unavailable"),
        ),
        (
            6,
            [*VLANS, VlanRow(vlan_id=20, fdb_id=6)],
            True,
            Translation(None, "vlan_table_unavailable"),
        ),
    ],
)
def test_translate_vlan(
    fdb_id: int | None, vlans: list[VlanRow] | None, complete: bool, expected: Translation
) -> None:
    assert translate_vlan(fdb_id, vlans, complete) == expected


# --- Stack translation (design D16) -----------------------------------------

IF_TYPES = {524: 6, 525: 6, 526: 6, 527: 6, 550: 53, 560: IF_TYPE_LAG, 570: 53, 580: 53}


def _stack(*rows: tuple[int, int, Any]) -> list[StackRow]:
    return [StackRow(higher_layer=h, lower_layer=lower, status=s) for h, lower, s in rows]


LAB_STACK = _stack(
    (0, 550, 1),
    (0, 560, 1),
    (524, 0, 1),
    (525, 0, 1),
    (526, 0, 1),
    (550, 524, 1),
    (560, 525, 1),
    (560, 526, 1),
)


@pytest.mark.parametrize(
    ("start", "rows", "complete", "expected"),
    [
        pytest.param(550, LAB_STACK, True, (524, None, (550, 524)), id="logical-unit-on-port"),
        pytest.param(560, LAB_STACK, True, (560, None, (560,)), id="aggregate"),
        pytest.param(524, LAB_STACK, True, (524, None, (524,)), id="physical-port"),
        pytest.param(527, LAB_STACK, True, (527, None, (527,)), id="no-stack-rows"),
        pytest.param(
            570,
            _stack((570, 524, 1), (570, 525, 1)),
            True,
            (570, "stack_branch_ambiguous", (570,)),
            id="branch-on-another-iftype",
        ),
        pytest.param(
            550,
            _stack((550, 524, 2), (550, 525, 3), (550, 526, 7), (550, 527, "x")),
            True,
            (550, None, (550,)),
            id="inactive-rows-ignored",
        ),
        pytest.param(
            560,
            _stack((560, 525, 1), (560, 526, 2)),
            True,
            (525, None, (560, 525)),
            id="not-in-service-member-ignored",
        ),
        pytest.param(
            550,
            _stack((0, 550, 1), (0, 524, 1)),
            True,
            (550, None, (550,)),
            id="higher-layer-zero-ignored",
        ),
        pytest.param(
            550,
            _stack((550, 0, 1), (550, 524, 1)),
            True,
            (524, None, (550, 524)),
            id="lower-layer-zero-only-ends",
        ),
        pytest.param(
            550, None, False, (550, "stack_table_unavailable", (550,)), id="table-unavailable"
        ),
        pytest.param(
            580,
            _stack((550, 524, 1)),
            False,
            (580, "stack_incomplete", (580,)),
            id="partial-without-the-interface",
        ),
        # The walk stopped inside 560's rows: 560.526 may have been lost, and
        # with it the aggregate.
        pytest.param(
            560,
            _stack((550, 524, 1), (560, 525, 1)),
            False,
            (560, "stack_incomplete", (560,)),
            id="partial-cut-inside-the-interface",
        ),
        pytest.param(
            550,
            _stack((550, 560, 1), (560, 525, 1)),
            False,
            (550, "stack_incomplete", (550,)),
            id="partial-cut-at-a-later-step",
        ),
        # Rows of 524 would come before 550.524 in the walk: it has none.
        pytest.param(
            550,
            _stack((550, 524, 1), (560, 525, 1)),
            False,
            (524, None, (550, 524)),
            id="partial-past-every-step",
        ),
        pytest.param(
            550,
            _stack((550, 999, 1)),
            True,
            (550, "lower_layer_unknown", (550,)),
            id="lower-layer-unknown",
        ),
        pytest.param(
            550,
            _stack((524, 550, 1), (550, 524, 1)),
            True,
            (550, "stack_loop", (550,)),
            id="loop",
        ),
    ],
)
def test_translate_stack(
    start: int,
    rows: list[StackRow] | None,
    complete: bool,
    expected: tuple[int, str | None, tuple[int, ...]],
) -> None:
    result = translate_stack(start, rows, complete, IF_TYPES)
    assert (result.port_if_index, result.failure, result.path) == expected


def test_aggregate_with_an_unknown_iftype_is_an_ambiguous_branch() -> None:
    types = {**IF_TYPES, 560: None}
    result = translate_stack(560, LAB_STACK, True, types)
    assert (result.port_if_index, result.failure) == (560, "stack_branch_ambiguous")

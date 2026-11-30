# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Decoding of LLDP identifiers and text values (fix-lldp-binary-identifiers D1-D3)."""

from __future__ import annotations

import ipaddress
from typing import Any

import pytest

from netscanner.discovery import cdp, mapping
from netscanner.snmp import GetResult, TableResult
from netscanner.snmp.tables import get_table
from netscanner.store.registry import Outcome

REPLACEMENT = "�"
IPV6 = ipaddress.IPv6Address("2001:db8::9")


# --- lldp_id by subtype (D1) ---------------------------------------------------


@pytest.mark.parametrize(
    ("subtype", "value", "kind", "expected"),
    [
        # networkAddress: chassis 5, port 4.
        (5, bytes([1, 10, 99, 0, 9]), "chassis", "10.99.0.9"),
        (4, bytes([1, 192, 0, 2, 7]), "port", "192.0.2.7"),
        (5, bytes([2]) + IPV6.packed, "chassis", "2001:db8::9"),
        (4, bytes([2]) + IPV6.packed, "port", "2001:db8::9"),
        # Unknown family, wrong length, nothing at all: hexadecimal.
        (5, bytes([6, 2, 0, 0, 0, 0, 1]), "chassis", "06:02:00:00:00:00:01"),
        (5, bytes([1, 10, 99, 0]), "chassis", "01:0a:63:00"),
        (5, bytes([2, 32, 1]), "chassis", "02:20:01"),
        (5, bytes([1, 10, 99, 0, 9, 9, 9]), "chassis", "01:0a:63:00:09:09:09"),
        (5, b"", "chassis", ""),
        # The port subtype 5 is interfaceName, not networkAddress.
        (5, b"ge-0/0/1", "port", "ge-0/0/1"),
        # macAddress: chassis 4, port 3; other lengths stay hexadecimal.
        (4, bytes.fromhex("020000aa0400"), "chassis", "02:00:00:aa:04:00"),
        (3, bytes.fromhex("020000aa0401"), "port", "02:00:00:aa:04:01"),
        (4, bytes.fromhex("020000aa04"), "chassis", "02:00:00:aa:04"),
        # Text subtypes.
        (7, b"lab-ph-01", "chassis", "lab-ph-01"),
        (6, b"ge-0/0/5", "chassis", "ge-0/0/5"),
        (1, "puerto-ñ".encode(), "port", "puerto-ñ"),
        # Bytes that are not printable text: hexadecimal, never U+FFFD.
        (7, bytes([0x01, 0x0A, 0x63, 0x00, 0x09]), "chassis", "01:0a:63:00:09"),
        (7, b"\xff\xfe\x01", "chassis", "ff:fe:01"),
        (6, b"lab\x07p", "chassis", "6c:61:62:07:70"),
    ],
)
def test_lldp_id(subtype: int, value: bytes, kind: str, expected: str) -> None:
    decoded = mapping.lldp_id(subtype, value, kind)
    assert decoded == expected
    assert REPLACEMENT not in decoded


def test_lldp_id_passes_non_bytes_through_the_text_rule() -> None:
    assert mapping.lldp_id(7, "lab-ph-01", "chassis") == "lab-ph-01"
    assert mapping.lldp_id(7, f"la{REPLACEMENT}", "chassis") == "6c:61:ef:bf:bd"
    assert mapping.lldp_id(7, None, "chassis") is None


# --- text rule (D2) --------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (b"lab-sw-01", "lab-sw-01"),
        (b"Juniper Networks, Inc. ex2300-24p\r\nline two\tend", None),  # kept as text
        (b"lab-sw-01\x00\x00", "lab-sw-01"),  # trailing NUL padding
        (b"\x00\x00", ""),
        (b"\xffabc", "ff:61:62:63"),  # invalid UTF-8
        (b"lab\x00s", "6c:61:62:00:73"),  # NUL inside the value
        (b"a\x1bb", "61:1b:62"),  # escape character
        (REPLACEMENT.encode(), "ef:bf:bd"),  # U+FFFD sent as valid UTF-8
        (b"", ""),
    ],
)
def test_text_rule(value: bytes, expected: str | None) -> None:
    decoded = mapping.text(value)
    assert decoded == (value.decode() if expected is None else expected)
    assert REPLACEMENT not in decoded


def test_text_leaves_other_types_unchanged() -> None:
    assert mapping.text(None) is None
    assert mapping.text(42) == 42
    assert mapping.text("plain") == "plain"


# --- Every caller of the text rule (1.2) ----------------------------------------

BINARY = b"\x01\xff\x00\x9c"


def _table(mib_object: str, rows: dict[tuple[int, ...], dict[str, Any]]) -> TableResult:
    return TableResult(
        mib_object=mib_object,
        outcome=Outcome.OK,
        complete=True,
        columns=tuple(get_table(mib_object).columns),
        rows=rows,
    )


def _strings(rows: Any) -> list[str]:
    found: list[str] = []
    for row in rows if isinstance(rows, list) else [rows]:
        for value in (row or {}).values():
            if isinstance(value, str):
                found.append(value)
            elif isinstance(value, list):
                found += [v for v in value if isinstance(v, str)]
    return found


def test_no_row_function_produces_a_replacement_character() -> None:
    texts = {
        "IF-MIB::ifTable": ({(1,): {"ifDescr": BINARY}}, mapping.if_table_rows),
        "IF-MIB::ifXTable": ({(1,): {"ifName": BINARY, "ifAlias": BINARY}}, mapping.if_xtable_rows),
        "LLDP-MIB::lldpLocPortTable": (
            {(1,): {"lldpLocPortIdSubtype": 7, "lldpLocPortId": BINARY, "lldpLocPortDesc": BINARY}},
            mapping.local_port_rows,
        ),
        "LLDP-MIB::lldpRemTable": (
            {
                (0, 1, 1): {
                    "lldpRemChassisIdSubtype": 5,
                    "lldpRemChassisId": BINARY,
                    "lldpRemPortIdSubtype": 7,
                    "lldpRemPortId": BINARY,
                    "lldpRemSysName": BINARY,
                    "lldpRemPortDesc": BINARY,
                    "lldpRemSysDesc": BINARY,
                }
            },
            mapping.remote_rows,
        ),
        "CISCO-CDP-MIB::cdpCacheTable": (
            {(1, 1): {"cdpCacheDeviceId": BINARY, "cdpCacheDevicePort": BINARY}},
            cdp.neighbor_rows,
        ),
    }
    produced: list[str] = []
    for mib_object, (rows, function) in texts.items():
        produced += _strings(list(function(_table(mib_object, rows))))
    entity = _table(
        "ENTITY-MIB::entPhysicalTable",
        {
            (1,): {
                "entPhysicalClass": 3,
                "entPhysicalModelName": BINARY,
                "entPhysicalSoftwareRev": BINARY,
            }
        },
    )
    produced += _strings(mapping.chassis_model(entity))
    local = _table(
        "LLDP-MIB::lldpLocalSystemData",
        {(0,): {"lldpLocChassisIdSubtype": 7, "lldpLocChassisId": BINARY}},
    )
    chassis = mapping.lldp_chassis(local)
    produced += [chassis[1]] if chassis else []
    system = GetResult(
        outcome=Outcome.OK,
        values={
            mapping.SYSTEM_OIDS["sys_descr"]: BINARY,
            mapping.SYSTEM_OIDS["sys_name"]: BINARY,
        },
    )
    produced += _strings(mapping.system_row(system))
    assert produced, "the check must see the decoded values"
    assert all(REPLACEMENT not in value for value in produced)
    assert "01:ff:00:9c" in produced

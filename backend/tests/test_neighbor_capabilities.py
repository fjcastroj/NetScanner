# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Capability decoding per protocol (device-neighbors spec, add-device-neighbors D6)."""

from __future__ import annotations

import pytest

from netscanner.discovery import cdp, mapping


@pytest.mark.parametrize(
    ("raw", "names"),
    [
        ("20", ["bridge"]),  # lab-sw-02
        ("10", ["wlanAccessPoint"]),  # lab-ap-01
        ("08", ["router"]),  # srx-01 as seen by lab-sw-01
        ("04", ["telephone"]),  # lab-ph-01
        ("01", ["stationOnly"]),  # lab-cam-01
        ("28", ["bridge", "router"]),
        ("00", []),
        ("", []),
        ("2080", ["bridge", "bit-8"]),  # a second octet has no defined name
    ],
)
def test_lldp_capabilities(raw: str, names: list[str]) -> None:
    assert mapping.lldp_capabilities(raw) == names


@pytest.mark.parametrize(
    ("raw", "names"),
    [
        ("00000009", ["router", "switch"]),
        ("00000001", ["router"]),
        ("00000028", ["switch", "igmp"]),
        ("00000080", ["bit-7"]),
        ("08", ["switch"]),
        ("", []),
    ],
)
def test_cdp_capabilities(raw: str, names: list[str]) -> None:
    assert cdp.capabilities(raw) == names


@pytest.mark.parametrize("raw", ["zz", "1", None])
def test_invalid_values_decode_to_nothing(raw: str | None) -> None:
    assert mapping.lldp_capabilities(raw) is None
    assert cdp.capabilities(raw) is None


def test_cdp_value_longer_than_32_bits_decodes_to_nothing() -> None:
    assert cdp.capabilities("0000000001") is None

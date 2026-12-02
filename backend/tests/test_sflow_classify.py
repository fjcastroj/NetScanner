# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Flow protocol classification by header (add-sflow-analysis D14)."""

from __future__ import annotations

import struct

import pytest

from netscanner.sflow.classify import LABELS, classify

from .sflow_lab import gen


def lab_datagram() -> bytes:
    return gen.Timeline().interval_emissions(0)[0].payload


@pytest.mark.parametrize(
    ("data", "label"),
    [
        (lab_datagram(), "sflow/5"),
        (gen.datagram([], agent="2001:db8::2"), "sflow/5"),
        (gen.sflow_other_version(4), "sflow/4"),
        (gen.sflow_other_version(2), "sflow/2"),
        (gen.netflow_v5(1), "netflow/5"),
        (gen.netflow_v5(30), "netflow/5"),
        (gen.netflow_v9(0), "netflow/9"),
        (gen.netflow_v9(1), "netflow/9"),
        (gen.netflow_v9(256), "netflow/9"),
        (gen.ipfix(2), "ipfix/10"),
        (gen.ipfix(3), "ipfix/10"),
        (gen.ipfix(300), "ipfix/10"),
        (b"NETSCANNER-TEST", "unknown"),
        (b"", "unknown"),
        (b"\x00\x00\x00", "unknown"),
    ],
)
def test_every_label(data: bytes, label: str) -> None:
    assert classify(data) == label
    assert label in LABELS


@pytest.mark.parametrize(
    "data",
    [
        gen.netflow_v9(2),  # reserved flowset ids 2 to 255
        gen.netflow_v9(255),
        gen.netflow_v9(0)[:23],  # shorter than header and flowset header
        gen.ipfix(2, length=999),  # length field differs from the datagram
        gen.ipfix(4),  # reserved set id
        gen.ipfix(255),
        struct.pack("!II", 5, 3) + bytes(20),  # sFlow 5 with an unknown address type
        struct.pack("!II", 3, 1) + bytes(20),  # sFlow 3 does not exist
    ],
)
def test_boundary_cases_are_unknown(data: bytes) -> None:
    assert classify(data) == "unknown"


# add-netflow-v5-input D3: NetFlow v5 is recognised by its version and a full
# header; the decoder decides whether its count and length are coherent, so
# these are netflow/5 (malformed) and no longer unknown.
@pytest.mark.parametrize(
    "data",
    [
        gen.netflow_v5(2, length=24 + 48 * 2 + 1),  # length does not match the count
        gen.netflow_v5(2, length=24 + 48),
        struct.pack("!HH", 5, 0) + bytes(20),  # zero records
        struct.pack("!HH", 5, 31) + bytes(20 + 48 * 31),  # more than 30
    ],
)
def test_incoherent_netflow_v5_is_still_netflow_v5(data: bytes) -> None:
    assert classify(data) == "netflow/5"


def test_netflow_v5_needs_a_full_header() -> None:
    assert classify(struct.pack("!HH", 5, 1) + bytes(19)) == "unknown"


def test_sflow_and_netflow_never_overlap() -> None:
    # sFlow's first 16 bits are 0; NetFlow and IPFIX carry their version there.
    for data in (gen.netflow_v5(1), gen.netflow_v9(0), gen.ipfix(2)):
        assert struct.unpack_from("!I", data)[0] not in (2, 4, 5)
    assert struct.unpack_from("!H", lab_datagram())[0] == 0

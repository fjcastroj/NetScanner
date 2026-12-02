# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Flow protocol and version of a datagram, from its first bytes (design D14).

``scripts/flow_census.py`` holds a copy of ``classify``: it has no
dependencies by design and cannot import this package. A test runs both on
the same synthetic datagrams and checks that they agree.

sFlow carries its version as a 32-bit word, so its first 16 bits are 0;
NetFlow and IPFIX carry theirs in the first 16 bits. The checks never overlap.
"""

from __future__ import annotations

import struct
from typing import Final

LABELS: Final = ("sflow/5", "sflow/4", "sflow/2", "netflow/5", "netflow/9", "ipfix/10", "unknown")


def classify(data: bytes) -> str:
    """One of ``LABELS``. Reads at most the first 24 bytes; never raises."""
    size = len(data)
    if size >= 8:
        version, address_type = struct.unpack_from("!II", data)
        if version in (2, 4, 5) and address_type in (1, 2):
            return f"sflow/{version}"
    if size < 4:
        return "unknown"
    first, second = struct.unpack_from("!HH", data)
    if first == 5 and size >= 24:  # the decoder checks count and length (add-netflow-v5-input D3)
        return "netflow/5"
    if first == 9 and size >= 24:
        (flowset,) = struct.unpack_from("!H", data, 20)
        if flowset in (0, 1) or flowset >= 256:
            return "netflow/9"
    if first == 10 and second == size and size >= 20:
        (set_id,) = struct.unpack_from("!H", data, 16)
        if set_id in (2, 3) or set_id >= 256:
            return "ipfix/10"
    return "unknown"

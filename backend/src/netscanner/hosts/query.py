# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Host search queries: one exact IP or MAC address (add-host-location D11).

An IP address is IPv4 or IPv6, without a zone. A MAC address is accepted in
the colon (``02:00:5e:10:00:01``), hyphen (``02-00-5E-10-00-01``), dotted
(``0200.5e10.0001``) or bare (``02005e100001``) form, in either case, and
is returned in the colon form, lowercase, as the store holds it. Anything
else is not a query; the caller answers without echoing it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Literal

MAX_QUERY_LENGTH = 64
_HEX2 = "[0-9A-Fa-f]{2}"
_HEX4 = "[0-9A-Fa-f]{4}"
_MAC_FORMS = (
    re.compile(rf"{_HEX2}(:{_HEX2}){{5}}"),
    re.compile(rf"{_HEX2}(-{_HEX2}){{5}}"),
    re.compile(rf"{_HEX4}\.{_HEX4}\.{_HEX4}"),
    re.compile(r"[0-9A-Fa-f]{12}"),
)


@dataclass(frozen=True)
class HostQuery:
    kind: Literal["ip", "mac"]
    value: str


def parse_mac(text: str) -> str | None:
    """The MAC address in the colon form, or None when ``text`` is not one."""
    if not any(form.fullmatch(text) for form in _MAC_FORMS):
        return None
    digits = re.sub(r"[^0-9A-Fa-f]", "", text).lower()
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def parse_query(text: str) -> HostQuery | None:
    """The address ``text`` stands for, or None when it is neither form."""
    text = text.strip()
    if not text or len(text) > MAX_QUERY_LENGTH:
        return None
    mac = parse_mac(text)
    if mac is not None:
        return HostQuery("mac", mac)
    if "%" in text:  # a zone is local to one host, not an address of the network
        return None
    try:
        return HostQuery("ip", str(ip_address(text)))
    except ValueError:
        return None


__all__ = ["MAX_QUERY_LENGTH", "HostQuery", "parse_mac", "parse_query"]

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NetFlow settings and the start-up log of addresses (add-netflow-v5-input 4.1, 4.4)."""

from __future__ import annotations

from ipaddress import ip_address, ip_network

import pytest
from pydantic import ValidationError

from netscanner.core.config import format_validation_error

from .conftest import Canaries, make_settings


def error_lines(canaries: Canaries, **overrides: object) -> list[str]:
    with pytest.raises(ValidationError) as exc:
        make_settings(canaries, **overrides)
    return format_validation_error(exc.value)


def test_defaults(canaries: Canaries) -> None:
    s = make_settings(canaries)
    assert s.netflow_port_list == (2055,)
    assert s.netflow_exporter_list == ()
    assert s.netflow_source_attribution is False
    assert s.netflow_untrusted_list == ()
    assert s.netflow_active_timeout == 1800


def test_exporter_assignments(canaries: Canaries) -> None:
    s = make_settings(
        canaries,
        netflow_ports="2055-2057",
        netflow_exporters=" 2055=10.99.0.13, 2056-2057=[2001:db8::7] ",
        netflow_untrusted_sources="192.0.2.0/24, 198.51.100.7",
    )
    assert s.netflow_exporter_list == (
        (range(2055, 2056), ip_address("10.99.0.13")),
        (range(2056, 2058), ip_address("2001:db8::7")),
    )
    assert s.netflow_untrusted_list == (
        ip_network("192.0.2.0/24"),
        ip_network("198.51.100.7/32"),
    )


def test_an_sflow_port_may_be_assigned(canaries: Canaries) -> None:
    # sFlow on that port keeps its agent attribution (sflow-receiver delta).
    s = make_settings(canaries, netflow_exporters="6343=10.99.0.13")
    assert s.netflow_exporter_list[0][0] == range(6343, 6344)


@pytest.mark.parametrize(
    ("sflow", "netflow", "port"),
    [
        ("2055", "2055", 2055),
        ("6343-6344", "6344", 6344),
        ("6343-6346", "6345-6350", 6345),
    ],
)
def test_port_in_both_settings(canaries: Canaries, sflow: str, netflow: str, port: int) -> None:
    (line,) = error_lines(canaries, sflow_ports=sflow, netflow_ports=netflow)
    assert f"port {port} is in both NETSCANNER_SFLOW_PORTS and NETSCANNER_NETFLOW_PORTS" in line


@pytest.mark.parametrize("value", ["netflow", "80", "70000", "2055-2070", "2056-2055"])
def test_invalid_netflow_ports(canaries: Canaries, value: str) -> None:
    (line,) = error_lines(canaries, netflow_ports=value)
    assert line.startswith("configuration error: NETSCANNER_NETFLOW_PORTS:")


@pytest.mark.parametrize(
    ("value", "fragment"),
    [
        ("2055", "PORT=ADDRESS"),
        ("2055=netflow-exporter.example", "not a host name"),
        ("2055=10.99.0.13,2055=192.0.2.1", "port 2055 is assigned twice"),
        ("2055-2056=10.99.0.13,2056=192.0.2.1", "port 2056 is assigned twice"),
        ("2056-2055=10.99.0.13", "range going upwards"),
    ],
)
def test_invalid_assignments(canaries: Canaries, value: str, fragment: str) -> None:
    (line,) = error_lines(canaries, netflow_ports="2055-2056", netflow_exporters=value)
    assert line.startswith("configuration error: NETSCANNER_NETFLOW_EXPORTERS:")
    assert fragment in line
    assert "10.99.0.13" not in line and "192.0.2.1" not in line and "example" not in line


def test_assignment_of_a_port_nobody_listens_on(canaries: Canaries) -> None:
    (line,) = error_lines(canaries, netflow_exporters="2056=10.99.0.13")
    assert "NETSCANNER_NETFLOW_EXPORTERS assigns port 2056" in line
    assert "10.99.0.13" not in line


def test_invalid_untrusted_sources(canaries: Canaries) -> None:
    (line,) = error_lines(canaries, netflow_untrusted_sources="10.99.0.0/24,gateway")
    assert line.startswith("configuration error: NETSCANNER_NETFLOW_UNTRUSTED_SOURCES:")
    assert "10.99.0.0" not in line


@pytest.mark.parametrize("value", [30, 59, 3601])
def test_active_timeout_range(canaries: Canaries, value: int) -> None:
    (line,) = error_lines(canaries, netflow_active_timeout=value)
    assert line.startswith("configuration error: NETSCANNER_NETFLOW_ACTIVE_TIMEOUT:")


def test_logged_settings_hold_no_host_address(canaries: Canaries) -> None:
    # add-netflow-v5-input D16: the generic settings line leaves out what only the
    # host side uses, and the assignments and untrusted sources (operator's addresses).
    s = make_settings(
        canaries,
        sflow_bind_address="192.0.2.80",
        web_bind="192.0.2.80:8443",
        netflow_exporters="2055=198.51.100.13",
        netflow_untrusted_sources="203.0.113.0/24",
    )
    text = repr(s) + str(s)
    for hidden in ("sflow_bind_address", "web_bind", "netflow_exporters", "192.0.2.80",
                   "198.51.100.13", "203.0.113.0"):  # fmt: skip
        assert hidden not in text
    assert "netflow_ports='2055'" in text


def test_listening_line_with_defaults(canaries: Canaries) -> None:
    from netscanner.sflow.service import listening_line

    line = listening_line(make_settings(canaries, sflow_bind_address="192.0.2.80"))
    assert line == (
        "flow receiver listening inside the container on 0.0.0.0, UDP ports sflow=6343"
        " netflow=2055; host publishing is set by Compose (NETSCANNER_SFLOW_BIND_ADDRESS)"
        " and is not visible here"
    )
    assert "192.0.2.80" not in line


def test_listening_line_with_ranges(canaries: Canaries) -> None:
    from netscanner.sflow.service import listening_line

    s = make_settings(canaries, sflow_ports="6343-6344", netflow_ports="2055-2057")
    assert "UDP ports sflow=6343-6344 netflow=2055-2057;" in listening_line(s)

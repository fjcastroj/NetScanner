# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""NETSCANNER_SFLOW_* settings (add-sflow-analysis task 3.1, D2, D9)."""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from netscanner.core.config import format_validation_error

from .conftest import Canaries, make_settings


def test_defaults(canaries: Canaries) -> None:
    s = make_settings(canaries)
    assert s.sflow_port_list == (6343,)
    assert s.sflow_bind_address == "127.0.0.1"
    assert (s.sflow_interval, s.sflow_top_n, s.sflow_retention) == (300, 20, timedelta(days=7))
    assert (s.sflow_max_datagram_bytes, s.sflow_max_rate, s.sflow_max_rate_per_agent) == (
        9216,
        5000,
        500,
    )
    assert (s.sflow_deviation_factor, s.sflow_baseline_intervals) == (3.0, 12)
    assert (s.sflow_min_baseline, s.sflow_min_samples) == (6, 30)


@pytest.mark.parametrize(
    ("value", "ports"),
    [("6400", (6400,)), ("6343-6344", (6343, 6344)), (" 1024-1031 ", tuple(range(1024, 1032)))],
)
def test_one_port_or_one_range(canaries: Canaries, value: str, ports: tuple[int, ...]) -> None:
    assert make_settings(canaries, sflow_ports=value).sflow_port_list == ports


def error_lines(canaries: Canaries, **overrides: object) -> list[str]:
    with pytest.raises(ValidationError) as exc:
        make_settings(canaries, **overrides)
    return format_validation_error(exc.value)


@pytest.mark.parametrize(
    "value",
    ["6343,6344", "6343 6344", "6343-6351", "161", "6344-6343", "70000", "", "sflow"],
)
def test_invalid_ports_name_the_setting(canaries: Canaries, value: str) -> None:
    (line,) = error_lines(canaries, sflow_ports=value)
    assert "NETSCANNER_SFLOW_PORTS" in line
    assert value.strip() == "" or value not in line  # the value is never repeated


def test_bind_address_must_be_an_address(canaries: Canaries) -> None:
    (line,) = error_lines(canaries, sflow_bind_address="sflow.example")
    assert "NETSCANNER_SFLOW_BIND_ADDRESS" in line
    assert make_settings(canaries, sflow_bind_address="[::1]").sflow_bind_address == "::1"


@pytest.mark.parametrize(
    ("overrides", "names"),
    [
        ({"sflow_deviation_factor": 1.4}, ["NETSCANNER_SFLOW_DEVIATION_FACTOR"]),
        ({"sflow_interval": 59}, ["NETSCANNER_SFLOW_INTERVAL"]),
        ({"sflow_top_n": 101}, ["NETSCANNER_SFLOW_TOP_N"]),
        ({"sflow_retention": timedelta(days=91)}, ["NETSCANNER_SFLOW_RETENTION"]),
        ({"sflow_min_samples": 9}, ["NETSCANNER_SFLOW_MIN_SAMPLES"]),
        (
            {"sflow_min_baseline": 7, "sflow_baseline_intervals": 6},
            ["NETSCANNER_SFLOW_MIN_BASELINE", "NETSCANNER_SFLOW_BASELINE_INTERVALS"],
        ),
        (
            {"sflow_max_rate": 100, "sflow_max_rate_per_agent": 200},
            ["NETSCANNER_SFLOW_MAX_RATE_PER_AGENT", "NETSCANNER_SFLOW_MAX_RATE"],
        ),
    ],
)
def test_invalid_values_name_the_settings(
    canaries: Canaries, overrides: dict[str, object], names: list[str]
) -> None:
    (line,) = error_lines(canaries, **overrides)
    for name in names:
        assert name in line

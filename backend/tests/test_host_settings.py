# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Settings of host location: defaults, bounds and cross-checks.

Task 2.2 of add-host-location (design D2, D9, D15; host-location spec,
"Host settings validated").
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from netscanner.core.config import Settings, format_validation_error

from .conftest import Canaries, make_settings


def refused(canaries: Canaries, **overrides: object) -> str:
    """The single error line of settings that must be refused."""
    with pytest.raises(ValidationError) as exc:
        make_settings(canaries, **overrides)
    [line] = format_validation_error(exc.value)
    return line


def test_host_defaults(canaries: Canaries) -> None:
    settings = make_settings(canaries)
    assert settings.fdb_max_rows == 50_000
    assert settings.host_retention == timedelta(days=30)
    # The defaults pass both cross-checks with the other defaults.
    assert settings.fdb_max_rows <= settings.snmp_max_rows
    assert settings.host_retention > settings.stale_after


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("fdb_max_rows", 100),
        ("fdb_max_rows", 200_000),  # equal to the default client limit
        ("host_retention", "P8D"),  # one day more than the default stale period
        ("host_retention", "P7DT1S"),  # just above it
        ("host_retention", "P365D"),
    ],
)
def test_each_bound_accepted(canaries: Canaries, field: str, value: object) -> None:
    make_settings(canaries, **{field: value})


def test_upper_row_bound_accepted_with_a_larger_client_limit(canaries: Canaries) -> None:
    settings = make_settings(canaries, fdb_max_rows=1_000_000, snmp_max_rows=1_000_000)
    assert settings.fdb_max_rows == 1_000_000


@pytest.mark.parametrize(
    ("field", "value", "overrides"),
    [
        ("fdb_max_rows", 99, {}),
        ("fdb_max_rows", 1_000_001, {"snmp_max_rows": 2_000_000}),
        ("host_retention", "P366D", {}),
        ("host_retention", "PT0S", {}),
    ],
)
def test_out_of_range_refused_naming_the_variable_without_the_value(
    canaries: Canaries, field: str, value: object, overrides: dict[str, object]
) -> None:
    line = refused(canaries, **{field: value}, **overrides)
    assert line.startswith(f"configuration error: NETSCANNER_{field.upper()}:")
    assert str(value) not in line


def test_row_limit_above_the_client_limit_is_refused(canaries: Canaries) -> None:
    line = refused(canaries, fdb_max_rows=60_000, snmp_max_rows=50_000)
    assert "NETSCANNER_FDB_MAX_ROWS must not be greater than NETSCANNER_SNMP_MAX_ROWS" in line
    assert "60000" not in line and "50000" not in line


def test_retention_shorter_than_the_stale_period_is_refused(canaries: Canaries) -> None:
    # The scenario of the spec: P3D with the default stale period of 7 days.
    line = refused(canaries, host_retention="P3D")
    assert "NETSCANNER_HOST_RETENTION must be greater than NETSCANNER_STALE_AFTER" in line
    assert "P3D" not in line and "3 days" not in line


@pytest.mark.parametrize(
    ("retention", "stale"), [("P7D", None), ("PT168H", None), ("P30D", "P30D")]
)
def test_retention_equal_to_the_stale_period_is_refused(
    canaries: Canaries, retention: str, stale: str | None
) -> None:
    """Equal periods would delete data the moment it became stale: the stale
    mark of RF-30 would never be seen."""
    overrides = {"host_retention": retention} | ({"stale_after": stale} if stale else {})
    line = refused(canaries, **overrides)
    assert "NETSCANNER_HOST_RETENTION must be greater than NETSCANNER_STALE_AFTER" in line
    assert retention not in line and "7 days" not in line and "30 days" not in line


def test_retention_follows_a_longer_stale_period(canaries: Canaries) -> None:
    refused(canaries, stale_after="P40D")  # the default retention of 30 days is now too short
    refused(canaries, stale_after="P40D", host_retention="P40D")  # equal: refused too
    settings = make_settings(canaries, stale_after="P40D", host_retention="P41D")
    assert settings.host_retention > settings.stale_after


def test_host_settings_from_the_environment(
    canaries: Canaries, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NETSCANNER_SECRET_KEY", canaries.secret_key)
    monkeypatch.setenv("NETSCANNER_DB_PASSWORD", canaries.db_password)
    monkeypatch.setenv("NETSCANNER_FDB_MAX_ROWS", "1000")
    monkeypatch.setenv("NETSCANNER_HOST_RETENTION", "P60D")
    settings = Settings()
    assert (settings.fdb_max_rows, settings.host_retention) == (1000, timedelta(days=60))
    monkeypatch.setenv("NETSCANNER_FDB_MAX_ROWS", "12")
    with pytest.raises(ValidationError) as exc:
        Settings()
    [line] = format_validation_error(exc.value)
    assert "NETSCANNER_FDB_MAX_ROWS" in line and "12" not in line

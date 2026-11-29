# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Tests for scripts/stack_test.py: reading `docker compose port` output."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import stack_test  # noqa: E402


@pytest.mark.parametrize(
    "output",
    ["", "\n", ":0", ":0\n", "0.0.0.0:0", "0.0.0.0:0\n", "[::]:0", "0.0.0.0:0\n[::]:0\n"],
)
def test_unpublished_port_forms(output: str) -> None:
    assert stack_test.port_unpublished(output)


@pytest.mark.parametrize(
    "output",
    ["0.0.0.0:5432", "0.0.0.0:5432\n", "[::]:8000", "0.0.0.0:0\n[::]:5432\n", "127.0.0.1:50"],
)
def test_published_port_fails(output: str) -> None:
    assert not stack_test.port_unpublished(output)

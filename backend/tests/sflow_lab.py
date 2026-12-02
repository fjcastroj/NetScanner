# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""The lab's synthetic sFlow and NetFlow generators, imported by the flow tests."""

from __future__ import annotations

import sys
from pathlib import Path

GENERATOR_DIR = Path(__file__).resolve().parents[2] / "lab" / "sflow"
if str(GENERATOR_DIR) not in sys.path:
    sys.path.insert(0, str(GENERATOR_DIR))

import generate as gen  # noqa: E402
import netflow as nfgen  # noqa: E402

__all__ = ["gen", "nfgen"]

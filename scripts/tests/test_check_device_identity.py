# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Device identity rule of scripts/check_confidentiality.py.

sanitize-lab-device-identity, design D4. Every forbidden value is built here
at run time from fragments, and the models and releases are invented, so this
file passes the check itself.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from test_check_confidentiality import Repo, write_allowlist

import check_confidentiality as cc


def j(*parts: str) -> str:
    return "".join(parts)


SYNTH_DESCR = (
    "Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, "
    "anonymised lab capture (NetScanner lab)"
)


@pytest.fixture
def repo(tmp_path: Path) -> Repo:
    return Repo(tmp_path)


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        # Juniper families and Fortinet products followed by a model number.
        (j("sr", "x", "345"), "device-model-family"),
        (j("v", "SRX", "12"), "device-model-family"),
        (j("E", "X", "9876", "-48T"), "device-model-family"),
        (j("model: ", "m", "x", "77"), "device-model-family"),
        (j("(", "QFX", "1234", ")"), "device-model-family"),
        (j("acx", "765"), "device-model-family"),
        (j("Forti", "Gate", "-", "123", "F"), "device-model-family"),
        (j("forti", "switch", " ", "4567"), "device-model-family"),
        (j("FG", "T", "_", "99"), "device-model-family"),
        (j("Forti", "AP", "321"), "device-model-family"),
        # The captured sysDescr format with a model other than lab00.
        (
            j("Juniper Networks, Inc. ", "abc", "123", " internet router, kernel JUNOS 0.0R0.0,"),
            "device-model-sysdescr",
        ),
        # Junos-style releases and JUNOS followed by any other version.
        (j("release ", "12", ".", "3", "R", "4", ".", "5"), "device-release"),
        (j("19", ".", "1", "R", "2", "-S3"), "device-release"),
        (j("JUNOS ", "21", ".", "4"), "device-release"),
        (j("Junos ", "0.0", "R", "0.1"), "device-release"),
        # Build-date field, vendor copyright years, product object identifiers.
        (j("Build", " date: ", "2000-01-01 00:00:00 UTC"), "device-build-date"),
        (j("build", "  date", ":"), "device-build-date"),
        (
            j("Copy", "right (c) ", "1999", "-", "2000", " Juniper Networks, Inc."),
            "device-copyright",
        ),
        (j("Copy", "right ", "2001", ", Fortinet"), "device-copyright"),
        (j("1.3.6.1.4.1.2636.", "1.1", ".1.", "2.99"), "device-product-oid"),
        (j("|6|", "1.3.6.1.4.1.12356.", "101", ".1.", "999"), "device-product-oid"),
        (j("1.3.6.1.4.1.12356.", "106", ".1.", "5"), "device-product-oid"),
    ],
)
def test_each_rule_fires(text: str, rule: str) -> None:
    assert rule in cc.scan_device_identity(text)


@pytest.mark.parametrize(
    "text",
    [
        # The lab's synthetic identity and its generic object identifiers.
        SYNTH_DESCR,
        "1.3.6.1.2.1.1.1.0|4|" + SYNTH_DESCR,
        "Juniper Networks, Inc. lab01 Ethernet Switch, synthetic lab device",
        "lab02 synthetic lab device (NetScanner lab), not a real capture",
        "1.3.6.1.2.1.1.2.0|6|1.3.6.1.4.1.2636.99999.1",
        "1.3.6.1.4.1.2636.99999.2 and 1.3.6.1.4.1.12356.99999.1",
        "firmware: JUNOS 0.0R0.0  # synthetic",
        "kernel JUNOS 0.0R0.0.",
        "'kernel JUNOS 0.0R0.0'",
        # Lab labels: srx01 is srx-01 without the hyphen, not a model.
        "srx-01, lab-srx-01, SRX01_SHA256, test_srx01_data_unchanged, SRX = 1",
        # Interface names, MIB object identifiers and ordinary versions.
        "ge-0/0/0",
        "ae0 and ae0.0, xe-0/0/1, reth0, fxp0, irb.100, vlan.10",
        "1.3.6.1.4.1.12356.101.4.1.1",
        "1.3.6.1.4.1.2636.3.1.13.1.5",
        "version 7.2.5",
        "v1.2.3.4.5",
        # Vendor names, families without numbers and prose.
        "Fortinet 12356, Juniper 2636",
        "The SRX, EX and FortiGate families; Junos releases; the image build-date field",
        "index12, flex10, complex123, max4096",
        "sha512-AbCd/Fgt123+xyz/fsw4567==",
        "Copyright 2026 Francisco Javier Castro",
    ],
)
def test_rule_quiet_on_synthetic_and_ordinary_text(text: str) -> None:
    assert cc.scan_device_identity(text) == []


def test_finding_reported_without_the_value(repo: Repo) -> None:
    model = j("sr", "x", "345")
    release = j("12", ".", "3", "R", "4")
    rel = repo.write("lab/snmpsim/data/x.snmprec", f"a\nkernel JUNOS {release} on {model}\n")
    code, out, _ = repo.run([rel])
    assert code == 1
    assert f"{rel}:2: device identity (device-model-family)" in out
    assert f"{rel}:2: device identity (device-release)" in out
    assert model not in out and release not in out


def test_allowlist_never_applies(repo: Repo) -> None:
    model = j("Forti", "Gate", "-", "123", "F")
    write_allowlist(repo, model, "docs/notes.md")
    rel = repo.write("docs/notes.md", f"Quoted: {model}\n")
    code, out, _ = repo.run([rel])
    assert code == 1 and "device identity (device-model-family)" in out
    assert model not in out


def test_cli_all_reports_device_identity(repo: Repo) -> None:
    subprocess.run(["git", "init", "-q"], cwd=repo.root, check=True)
    repo.write("lab/snmpsim/data/clean.snmprec", "1.3.6.1.2.1.1.1.0|4|" + SYNTH_DESCR + "\n")
    assert cc.main(["--all", "--root", str(repo.root)]) == 0
    repo.write("docs/notes.md", j("1.3.6.1.4.1.2636.", "1.1", ".1.", "2.99") + "\n")
    assert cc.main(["--all", "--root", str(repo.root)]) == 1

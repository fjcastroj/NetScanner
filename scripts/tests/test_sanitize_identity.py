# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Identity step of the anonymisation (lab/sanitize_identity.py, design D7).

Inputs are built here from fragments, so no forbidden value is written
literally; the original capture and local/ are never read.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "lab"))

import sanitize_identity as si  # noqa: E402

DATA = REPO / "lab" / "snmpsim" / "data"
SYNTH_DESCR, SYNTH_OID = si.SYNTHETIC[2636]

# Invented values in the shape of a real identity, built at run time.
MODEL = "zz" + "9" + "99"
RELEASE = "9.9" + "R" + "9.9"
BUILD = "Build" + " date: " + "2000-01-01 00:00:00 UTC"
YEARS = "Copy" + "right (c) " + "1999-2000"
REAL_LIKE_DESCR = (
    f"Juniper Networks, Inc. {MODEL} internet router, kernel JUNOS {RELEASE}, "
    f"{BUILD} {YEARS} Juniper Networks, Inc."
)
PRODUCT_OID = "1.3.6.1.4.1.2636." + "1.1" + ".1.2" + ".9999"
OTHER_LINES = [
    "1.3.6.1.2.1.1.3.0|67|12345",
    "1.3.6.1.2.1.1.5.0|4|lab-dev-99",
    "1.3.6.1.2.1.2.2.1.2.1|4|ge-0/0/0",
]


def capture(
    *,
    descr: str = REAL_LIKE_DESCR,
    oid: str = PRODUCT_OID,
    lldp: bool = True,
    descr_tag: str = "4",
) -> str:
    lines = []
    if lldp:
        lines.append(f"{si.LLDP_LOC_SYS_DESC}|{descr_tag}|{descr}")
    lines += [f"{si.SYS_DESCR}|{descr_tag}|{descr}", f"{si.SYS_OBJECT_ID}|6|{oid}", *OTHER_LINES]
    return "\n".join(lines) + "\n"


def test_identity_replaced_with_the_exact_synthetic_values() -> None:
    out = si.sanitize(capture())
    lines = out.split("\n")
    assert lines[0] == f"{si.LLDP_LOC_SYS_DESC}|4|{SYNTH_DESCR}"
    assert lines[1] == f"{si.SYS_DESCR}|4|{SYNTH_DESCR}"
    assert lines[2] == f"{si.SYS_OBJECT_ID}|6|{SYNTH_OID}"
    assert SYNTH_DESCR == (
        "Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, "
        "anonymised lab capture (NetScanner lab)"
    )
    assert SYNTH_OID == "1.3.6.1.4.1.2636.99999.1"
    for value in (MODEL, RELEASE, BUILD, YEARS, PRODUCT_OID):
        assert value not in out


def test_other_lines_unchanged_and_order_kept() -> None:
    out = si.sanitize(capture())
    assert out.split("\n")[3:] == [*OTHER_LINES, ""]


def test_hex_tagged_description_is_written_as_text() -> None:
    hex_descr = REAL_LIKE_DESCR.encode().hex()
    out = si.sanitize(capture(descr=hex_descr, descr_tag="4x"))
    assert f"{si.SYS_DESCR}|4|{SYNTH_DESCR}" in out.split("\n")
    assert hex_descr not in out


def test_capture_without_lldp_local_description() -> None:
    out = si.sanitize(capture(lldp=False))
    assert si.LLDP_LOC_SYS_DESC not in out
    assert f"{si.SYS_DESCR}|4|{SYNTH_DESCR}" in out.split("\n")


def test_idempotent() -> None:
    once = si.sanitize(capture())
    assert si.sanitize(once) == once


def test_committed_capture_is_already_sanitized() -> None:
    """A new run cannot reintroduce anything in these objects of srx-01."""
    text = (DATA / "srx-01.snmprec").read_text(encoding="utf-8")
    assert si.sanitize(text) == text


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        (capture(oid="1.3.6.1.4.1.12356." + "101.1." + "9999"), "enterprise 12356"),
        (capture(oid="1.3.6.1.2.1.1"), "not in the enterprises subtree"),
        ("\n".join(OTHER_LINES), "1.3.6.1.2.1.1.2.0 is missing"),
        (f"{si.SYS_OBJECT_ID}|6|{PRODUCT_OID}\n", "1.3.6.1.2.1.1.1.0 is missing"),
        (capture() + f"{si.SYS_DESCR}|4|{REAL_LIKE_DESCR}\n", "more than once"),
    ],
    ids=["other-enterprise", "no-enterprise", "no-sysobjectid", "no-sysdescr", "duplicate"],
)
def test_rejected_without_guessing(text: str, reason: str) -> None:
    with pytest.raises(si.IdentityError, match=reason) as info:
        si.sanitize(text)
    for value in (MODEL, RELEASE, PRODUCT_OID, REAL_LIKE_DESCR):
        assert value not in str(info.value)


def test_cli_writes_lf_and_reports_errors_without_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    source, output = tmp_path / "in.snmprec", tmp_path / "out.snmprec"
    source.write_text(capture(), encoding="utf-8", newline="\n")
    assert si.main([str(source), str(output)]) == 0
    assert output.read_bytes() == si.sanitize(capture()).encode("utf-8")
    assert b"\r" not in output.read_bytes()

    source.write_text(capture(oid="1.3.6.1.4.1.9.1.9999"), encoding="utf-8", newline="\n")
    assert si.main([str(source), str(tmp_path / "rejected.snmprec")]) == 2
    err = capsys.readouterr().err
    assert "enterprise 9" in err
    assert REAL_LIKE_DESCR not in err and MODEL not in err
    assert not (tmp_path / "rejected.snmprec").exists()

    assert si.main([str(tmp_path / "missing.snmprec"), str(output)]) == 2
    assert "cannot read the capture" in capsys.readouterr().err

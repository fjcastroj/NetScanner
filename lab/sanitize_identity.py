# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Replace the device identity of an anonymised capture with the lab's synthetic one.

Identity step of the anonymisation (sanitize-lab-device-identity, design D7).
The private capture kit runs it on its anonymised ``.snmprec`` output before
review:

    python -I lab/sanitize_identity.py <anonymised.snmprec> <output.snmprec>

It writes ``sysDescr`` and ``lldpLocSysDesc`` as the synthetic description in
the format the Juniper model rule matches, and ``sysObjectID`` as the generic
object identifier of the same enterprise, outside its product branch. Every
other line is copied unchanged. Devices are identified in the repository only
by their vendor, so no model, release, build-date field, copyright years or
product object identifier survives in these objects.

Only the Juniper enterprise (2636) has a synthetic identity: it is the only
vendor with a real capture. Anything else is rejected, never guessed. Messages
never include a value read from the input. Standard library only.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

SYS_DESCR = "1.3.6.1.2.1.1.1.0"
SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
LLDP_LOC_SYS_DESC = "1.0.8802.1.1.2.1.3.4.0"
ENTERPRISES = "1.3.6.1.4.1."

# Enterprise number -> (synthetic description, generic object identifier).
SYNTHETIC = {
    2636: (
        "Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, "
        "anonymised lab capture (NetScanner lab)",
        "1.3.6.1.4.1.2636.99999.1",
    ),
}


class IdentityError(Exception):
    """The capture cannot be given a synthetic identity; the message holds no input value."""


def _enterprise(oid: str) -> int | None:
    if not oid.startswith(ENTERPRISES):
        return None
    head = oid[len(ENTERPRISES) :].split(".", 1)[0]
    return int(head) if head.isdigit() else None


def sanitize(text: str) -> str:
    """The capture ``text`` with its identity objects replaced (idempotent)."""
    lines = text.split("\n")
    found: dict[str, int] = {}
    for i, line in enumerate(lines):
        oid = line.split("|", 1)[0]
        if oid in (SYS_DESCR, SYS_OBJECT_ID, LLDP_LOC_SYS_DESC):
            if oid in found:
                raise IdentityError(f"{oid} appears more than once")
            if line.count("|") < 2:
                raise IdentityError(f"{oid} is not an oid|tag|value line")
            found[oid] = i
    for required in (SYS_OBJECT_ID, SYS_DESCR):
        if required not in found:
            raise IdentityError(f"{required} is missing")
    number = _enterprise(lines[found[SYS_OBJECT_ID]].split("|", 2)[2])
    if number is None:
        raise IdentityError(f"{SYS_OBJECT_ID} is not in the enterprises subtree")
    if number not in SYNTHETIC:
        raise IdentityError(f"no synthetic identity is defined for enterprise {number}")
    descr, object_id = SYNTHETIC[number]
    lines[found[SYS_DESCR]] = f"{SYS_DESCR}|4|{descr}"
    lines[found[SYS_OBJECT_ID]] = f"{SYS_OBJECT_ID}|6|{object_id}"
    if LLDP_LOC_SYS_DESC in found:
        lines[found[LLDP_LOC_SYS_DESC]] = f"{LLDP_LOC_SYS_DESC}|4|{descr}"
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("source", type=Path, help="anonymised .snmprec capture")
    parser.add_argument("output", type=Path, help="where to write the result")
    args = parser.parse_args(argv)
    try:
        text = args.source.read_text(encoding="utf-8")
        result = sanitize(text)
    except IdentityError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (OSError, UnicodeDecodeError) as exc:
        print(f"error: cannot read the capture ({type(exc).__name__})", file=sys.stderr)
        return 2
    args.output.write_text(result, encoding="utf-8", newline="\n")
    print(f"wrote {args.output.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

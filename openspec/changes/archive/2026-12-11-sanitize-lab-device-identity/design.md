## Context

`srx-01` is the only real, anonymised capture in the lab. Its anonymisation replaced addresses, names and identifiers, but kept the device identity: the model and Junos release in `sysDescr` and `lldpLocSysDesc`, the image build-date field and vendor copyright years in the same strings, and a `sysObjectID` in the Juniper product branch, which names the model. The B0 inventory of the repository found these values in 22 files (62 lines), plus:

- the same model in `lab-sw-01`'s LLDP description of `srx-01`, copied by the generator;
- real Juniper and Fortinet model names and product object identifiers on the synthetic switches;
- Juniper and Fortinet product object identifiers in backend fixtures;
- family names (SRX, EX, FortiGate) for devices of the evaluation network in hypotheses and notes.

Decision of the author: devices of the evaluation network are identified only by vendor. The labels `srx-01`, `lab-dev-01` and the test constant `SRX` stay (option A), and so do hardware traits of the capture. Git history is not rewritten.

What depends on the current values:

- The Juniper model rule (`backend/src/netscanner/vendors/juniper.py`) only needs the captured format: `Juniper Networks, Inc. <model> internet router, kernel JUNOS <version>,` with `<model>` matching `[a-z]{2,4}[0-9]{2,5}[a-z0-9-]{0,16}` and `<version>` matching `[0-9]{1,3}\.[0-9]{1,3}[A-Z][0-9A-Za-z.-]{1,24}`. A trailing comma after the version is required.
- Vendor inference uses only the enterprise number of `sysObjectID` (`store/registry.py`); no code reads a product arc. Tests compare it with the enterprise number or the vendor name.
- `scripts/tests/test_lab_generator.py` pins the SHA-256 of `srx-01.snmprec` and checks that regeneration is byte-identical.

## Goals / Non-Goals

**Goals:**
- No real model, family-with-number, software release, build-date field, vendor copyright years or product object identifier of a real device in any tracked file.
- The same behaviour of the lab, the Juniper rule and vendor inference, with synthetic values.
- A check that keeps such values out from now on, without containing them.

**Non-Goals:**
- Rewriting history.
- Renaming lab labels.
- Removing hardware traits.
- Changing the Juniper rule.

## Decisions

### D1. Synthetic identity of `srx-01` in the captured format — Decision

The capture's `sysDescr` (`1.3.6.1.2.1.1.1.0`) and `lldpLocSysDesc` (`1.0.8802.1.1.2.1.3.4.0`) become:

`Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, anonymised lab capture (NetScanner lab)`

- `lab00` fits the rule's model pattern, and `0.0R0.0` fits its version pattern.
- The trailing text after the comma keeps the comma the version pattern needs. It replaces the build-date field and the copyright years, without inventing a date.
- The Juniper rule therefore infers model `lab00` and version `0.0R0.0`, with the same method and fragments, and its code does not change.
- Only these two lines and `sysObjectID` change in the capture. The anonymisation note in the manifest records the replacement.

Alternative rejected: keeping a synthetic build-date field. A synthetic date adds nothing to any test, and leaving it out lets the check reject the field everywhere.

### D2. Object identifiers outside the product branches — Decision

| Device | New `sysObjectID` |
|---|---|
| `srx-01` | `1.3.6.1.4.1.2636.99999.1` |
| `lab-sw-01`, `lab-sw-03` | `1.3.6.1.4.1.2636.99999.2` |
| `lab-sw-02` | `1.3.6.1.4.1.12356.99999.1` |

- They stay in their enterprises (2636 Juniper, 12356 Fortinet), so the vendor is still inferred, as inferred data with the `enterprise-registry` method, and the Juniper rule is still selected for 2636.
- Arc 99999 is not a product or MIB branch of either enterprise. Its value carries no meaning beyond "lab device of this enterprise".
- Backend fixtures that use product identifiers (the Juniper product branch, the Fortinet model branch) move to these values. Before the change, a task checks that no test or rule depends on a product arc: today only the enterprise number is read.

### D3. Synthetic switch models — Decision

- `lab-sw-01` and `lab-sw-03`: `Juniper Networks, Inc. lab01 Ethernet Switch, synthetic lab device (NetScanner lab), not a real capture`.
- `lab-sw-02`: `lab02 synthetic lab device (NetScanner lab), not a real capture`, keeping its Fortinet enterprise object identifier.

The switches keep every other value: the seed, the derived addresses, and the LLDP and forwarding data. The Juniper rule still infers nothing for `lab01`, because the format is not `internet router`, so the scenario "Juniper sysDescr in another format" still holds. The generator output is regenerated and must be byte-identical across two runs.

### D4. Device identity rule in the confidentiality check — Decision

A new rule in `scripts/check_confidentiality.py` applies to every scanned file: staged files in the hook, all tracked files with `--all`. This covers `lab/`, the fixtures and the documentation, so that the whole repository stays at zero. A finding is reported with file, line and rule name, never with the matched value, as for confidential terms.

| Rule | Rejects | Allowed |
|---|---|---|
| `device-model-family` | A Juniper family (SRX, vSRX, EX, MX, QFX, ACX, PTX, NFX) or a Fortinet product (FortiGate, FortiSwitch, FortiAP, FGT, FSW, FAP), case-insensitive, immediately followed by a model number (two to five digits, the first not zero; for Fortinet an optional space, hyphen or underscore before it) | nothing |
| `device-model-sysdescr` | The model in the captured Juniper `sysDescr` format, by the rule's own model pattern | only `lab00` |
| `device-release` | A Junos-style release (digits, dot, digits, `R`, digits, optional dot and digits) as a whole token, and `JUNOS` followed by a version | only `0.0R0.0` |
| `device-build-date` | An image build-date field (the words "build" and "date" followed by a colon) | nothing |
| `device-copyright` | Vendor copyright years: `Copyright (c)` with a year or range followed by Juniper or Fortinet | nothing |
| `device-product-oid` | An object identifier in the Juniper product branch (`1.3.6.1.4.1.2636.1.1.1`) or the Fortinet model branches (`1.3.6.1.4.1.12356.101.1`, `1.3.6.1.4.1.12356.106.1`), followed by further arcs | nothing |

- The synthetic values are exceptions built into the rule, not allowlist entries, because they are allowed in any file.
- The allowlist is not used for this rule. A real value must never be added to any list.
- A false positive on a legitimate reference, such as a quotation from a vendor's public documentation, is resolved by narrowing the pattern or by an exclusion of one rule for one path. Every such exclusion is recorded in this design with its reason, and it is reported to the author when it appears.
- The check's own source holds only regular expressions, which do not match themselves.
- Its tests build the forbidden values at run time from fragments, as the existing negative tests do.
- Refinement found in group 1: the lab label `srx-01` is also written `srx01` in identifiers (`SRX01_SHA256`, test names). Those are labels, kept by option A, and are not models: model numbers never start with zero, so the family pattern requires a first digit from 1 to 9. One-digit models (such as an MX with a single digit) are not caught by the family pattern; this is accepted, because no such device is in the evaluation network.
- Refinement found in group 5: a family or product name must not follow a letter, a digit, `_`, `+` or `/`. Without this, identifiers (`index12`, `complex123`) and base64 text (such as package integrity hashes) could match. With it, `--all` finds nothing in the repository.
- Exclusions by path and rule: none were needed. If one is added later, it is listed here with its reason.
- The rule's patterns are deliberately narrow so that it cannot fire on interface names (`ge-0/0/0`, `ae0`), MIB objects or ordinary version strings. A test checks this on such values.

Alternative rejected: a check limited to `lab/` and fixtures. The author's decision 6 asks for zero hits over the whole repository, and the documentation is where values were copied by hand.

### D5. Docs and archived text — Decision

- `docs/vendors/juniper-<model>.md` becomes `docs/vendors/juniper-firewall.md`. Its title and scope sentence say "a Juniper firewall, anonymised capture of 2026-11-03". Every link is updated: `docs/vendors/README.md`, `docs/decisions/snmp-library.md`, `lab/README.md`, the Juniper rule docstring and `CHANGELOG.md`.
- Devices of the evaluation network are named "Juniper firewall", "Juniper switches" and "Fortinet firewall"; "Junos" stays.
- Observations scoped to "that model and firmware" are scoped to "that captured device on that date".
- Archived changes in `openspec/changes/archive/` are edited in the same way: values replaced by the synthetic ones or by "the captured Juniper firewall", and file names and links updated. Requirements are not otherwise changed. They are records, and editing them is acceptable because the history is the record of the original text.
- `CHANGELOG.md`: earlier entries are rewritten without the values. A new `[Unreleased]` entry under `### Changed` describes this change without values.

### D6. Purpose of three specifications — Decision

OpenSpec deltas do not carry `Purpose`, so it is written directly in `openspec/specs/<name>/spec.md`. Archiving keeps it, and this is checked after the archive.

- **host-location:** "Builds the inventory of end hosts from forwarding and IP-MAC tables, decides the role of each port and locates every host on its access port with the evidence behind it. It also covers search by IP or MAC address, history, staleness and retention of host data, and keeps host identifiers out of logs and URLs."
- **snmp-client:** "Provides read-only SNMP access (v2c and v3) behind a project interface that the store can rely on. It classifies table walks and failures as the provenance rules require (RF-06), bounds the load on each device (RNF-06) and never exposes credentials."
- **snmp-lab:** "Defines the test lab: an anonymised real capture and synthetic devices generated reproducibly, each with its origin in a manifest, runnable with one command, plus synthetic sFlow and NetFlow v5 generators. Real devices are identified only by their vendor."

### D7. Identity step for the anonymisation — Decision

The anonymiser that turns a raw capture into `srx-01.snmprec` is not in the repository: it is part of the private capture kit, outside the repository and outside what AI tools may read (docs/confidentiality.md). Its behaviour on `sysDescr`, `lldpLocSysDesc` and `sysObjectID` cannot be checked or changed here.

So the repository gets a standard-library step, `lab/sanitize_identity.py`, that the kit runs on its anonymised output before review: `python -I lab/sanitize_identity.py <anonymised.snmprec> <output.snmprec>`.

- It replaces `sysDescr` and `lldpLocSysDesc` with the synthetic description of D1, and `sysObjectID` with the generic object identifier of the same enterprise (D2). The values are written exactly, with tags `4` and `6`, whatever the input tags were.
- It is defined only for the Juniper enterprise (2636), the only vendor with a real capture. For any other enterprise, a missing or malformed `sysObjectID`, or a missing `sysDescr`, it fails with exit code 2 and a message without any value from the input. It does not guess an identity.
- Every other line is copied unchanged, so it composes with the kit's other replacements.
- It is idempotent. Run on the committed `srx-01.snmprec`, it gives the same bytes, which proves that a new run cannot reintroduce the model, release, build-date field or product object identifier in those three objects.
- Tests use only inputs built in the test, never the original capture or anything in `local/`.
- Descriptions of LLDP neighbours and other free text stay the responsibility of the kit's free-text scrubbing. The device identity rule of the confidentiality check (D4) rejects any value that slips through when it is committed.

The kit itself must be changed by the author to call this step. Doing so is outside the repository.

## Risks / Trade-offs

- **The real values stay in Git history.** Accepted by the author; out of scope.
- **The pinned SHA-256 and regenerated files change.** Expected; the determinism test still runs twice and compares.
- **False positives of the new rule in future text.** The patterns need a model number, a release in Junos form, or an object identifier in a product branch. A real false positive is fixed by narrowing the pattern or by a justified exclusion of one rule for one path (D4), never by listing a value.
- **The Juniper rule's documented scope** ("the format observed in the capture") is still true: the format is kept, only the values are synthetic.

## Data model and security impact

- No schema, API or UI change.
- Inventory data of the lab shows model `lab00` and version `0.0R0.0` for `srx-01`.
- Stored deployments that discovered the old lab keep their old rows until rediscovery. This is acceptable, because they are lab databases.

## Migration Plan

- Regenerate the lab data and restart the lab Compose project if it is running.
- No database migration.

## Open Questions

None.

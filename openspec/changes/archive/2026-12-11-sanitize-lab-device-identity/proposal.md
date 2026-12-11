## Why

The repository will become public. The anonymised lab capture `srx-01` (sysName `lab-dev-01`) still holds the real device's identity: the model and Junos release in `sysDescr` and `lldpLocSysDesc`, the image build-date field, the vendor copyright years, and a `sysObjectID` from the Juniper product branch, which names the model. The same values are repeated in the derived LLDP data of `lab-sw-01`, in the manifest, in tests and fixtures, in the docs, in the specifications and in archived OpenSpec changes. The synthetic switches use real Juniper and Fortinet model names and product object identifiers.

Decision of the author: devices of the evaluation network are identified in the repository only by their vendor (Juniper, Fortinet), never by family, model or software release. The lab keeps every behaviour that the tests rely on.

## What Changes

- **Lab data.** In `lab/snmpsim/data/srx-01.snmprec`:
  - `sysDescr` and `lldpLocSysDesc` become a synthetic value in the captured format: `Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, anonymised lab capture (NetScanner lab)`. It has no build-date field and no copyright years;
  - `sysObjectID` becomes `1.3.6.1.4.1.2636.99999.1`, in the Juniper enterprise but outside its product branch.
  - Nothing else in the capture changes.
- **Synthetic devices.** `lab/generate_synthetic.py` gives:
  - `lab-sw-01` and `lab-sw-03` the model `lab01` and `sysObjectID` `1.3.6.1.4.1.2636.99999.2`;
  - `lab-sw-02` the model `lab02` and `sysObjectID` `1.3.6.1.4.1.12356.99999.1`, in the Fortinet enterprise but outside its product branches.
  - The generated files are regenerated; `lab-sw-01`'s LLDP description of `srx-01` follows the new capture. The generator stays deterministic.
- **Manifest and lab README.** `srx-01` is recorded as a real, anonymised Juniper firewall, captured on 2026-11-03. Its model and firmware are recorded as the synthetic values, stating what was replaced. Synthetic switches are described without real models.
- **Juniper model rule.** No change in behaviour: on `srx-01` it infers model `lab00` and version `0.0R0.0`. Only its docstring changes. The vendor is still inferred as Juniper from enterprise 2636.
- **Tests and fixtures.** Expected values, test names, the SHA-256 constant of `srx-01.snmprec` in the generator test, and Juniper and Fortinet product object identifiers in fixtures are moved to the synthetic values.
- **Confidentiality check.** `scripts/check_confidentiality.py` gets a device identity rule. In every scanned file it rejects:
  - model names of known Juniper and Fortinet families;
  - a model in the captured `sysDescr` format other than `lab00`;
  - Junos-style releases other than `0.0R0.0`;
  - image build-date fields;
  - vendor copyright years;
  - object identifiers in the Juniper and Fortinet model branches.
  It reports file and line without the value.
- **Docs.**
  - `docs/vendors/juniper-<model>.md` is renamed to `docs/vendors/juniper-firewall.md`, and every link is updated.
  - Hypotheses and notes name devices of the network as "Juniper firewall", "Juniper switches" and "Fortinet firewall"; "Junos" stays. Hardware traits (interface count, `ifIndex` range, `reth` interfaces) stay.
  - `CHANGELOG.md` entries are rewritten without the values.
  - `docs/confidentiality.md` describes the new rule.
- **OpenSpec text.**
  - The archived changes are edited so that a search over the whole repository finds no real model, release, build-date field or copyright years.
  - The `Purpose` of `host-location`, `snmp-client` and `snmp-lab` is written.
- Labels stay: `srx-01`, `lab-dev-01` and the test constant `SRX`.

## Requirement IDs

- RNF-08: vendor-specific rules isolated and scoped to verified captures; the rule and its scope are kept.
- RF-11: inventory model and version; the lab now shows them as synthetic values.

## Out of scope

- Rewriting Git history. The real values remain in earlier commits; this is a decision of the author.
- Renaming the labels `srx-01`, `lab-dev-01` or the test constant `SRX`.
- Hardware traits of the capture (259 interfaces, `ifIndex` values up to 773, chassis cluster `reth` interfaces).
- Changing the Juniper model rule or adding vendor rules.
- Generic examples that do not identify a device: the `fgSysVersion` object identifier and the `7.2.5` version string in the confidentiality specification.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `snmp-lab`:
  - the manifest records real devices by vendor only;
  - real-data observations are scoped to the captured device and date;
  - a new requirement covers device identity in lab data.
- `network-observations`:
  - the Juniper rule scenario uses the synthetic values;
  - the vendor is still inferred from a non-product object identifier.
- `data-confidentiality`: new requirement for the device identity rule.

## Impact

- **Lab:** `lab/snmpsim/data/*.snmprec`, `lab/generate_synthetic.py`, `lab/manifest.yaml`, `lab/README.md`.
- **Backend:** the docstring of `backend/src/netscanner/vendors/juniper.py`. Tests:
  - `test_vendor_juniper.py`, `test_api_routes.py`, `test_discovery_lab.py`, `test_snmp_contract.py`;
  - `test_lldp_decoding.py`, `test_store_observations.py`, `test_store_blocks.py`, `test_store_evaluation.py`;
  - `store_lab.py`.
- **Frontend:** `frontend/src/pages.test.tsx`.
- **Scripts:** `scripts/check_confidentiality.py`, `scripts/tests/test_check_confidentiality.py`, `scripts/tests/test_lab_generator.py`.
- **Docs:** `CHANGELOG.md`, `docs/vendors/`, `docs/decisions/snmp-library.md`, `docs/architecture.md`, `docs/confidentiality.md`.
- **OpenSpec:** `openspec/specs/` (Purpose of three specifications) and `openspec/changes/archive/`.
- No change to the database schema, the API, the UI or the deployment.

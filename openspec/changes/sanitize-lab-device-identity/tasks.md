## 1. Lab data and generator

- [x] 1.1 Check that no test or rule depends on a product object identifier or a real model value (design D2). Confirm that vendor inference reads only the enterprise number and that the Juniper rule needs only its format. List every test that reads `srx-01`'s `sysDescr` or `sysObjectID`, or a switch's description or object identifier
- [x] 1.2 In `lab/snmpsim/data/srx-01.snmprec`, replace `sysDescr` and `lldpLocSysDesc` with the synthetic description, and `sysObjectID` with `1.3.6.1.4.1.2636.99999.1` (design D1, D2). Check that no other line changes
- [x] 1.3 In `lab/generate_synthetic.py`:
  - set `lab01` and `1.3.6.1.4.1.2636.99999.2` for `lab-sw-01` and `lab-sw-03`;
  - set `lab02` and `1.3.6.1.4.1.12356.99999.1` for `lab-sw-02`;
  - rename the constants named after real models;
  - update the docstrings and comments (design D3).
  Regenerate the lab data and check that two runs are byte-identical
- [x] 1.4 Update `lab/manifest.yaml`:
  - `srx-01` as a real, anonymised Juniper firewall with the synthetic model and firmware;
  - an anonymisation note on what was replaced;
  - switch descriptions without real models.
- [x] 1.5 Update `scripts/tests/test_lab_generator.py`:
  - the SHA-256 constant of `srx-01.snmprec` (its name `SRX01_SHA256` is the label, kept);
  - test names that hold the model (none: `srx01` in names is the label, kept);
  - new assertions for the synthetic descriptions and object identifiers of all four devices, and for `lab-sw-01`'s LLDP description of `srx-01`.

- [x] 1.6 Done ahead of group 3 so that `lab/` has no real value: `lab/README.md` without the model, release or real object identifiers; the vendor note renamed to `docs/vendors/juniper-firewall.md` with `git mv`, and its links updated in `lab/README.md`, `docs/vendors/README.md`, `docs/decisions/snmp-library.md`, `CHANGELOG.md` and the Juniper rule docstring (the archived changes follow in 4.2)

## 2. Backend and frontend tests, fixtures and docstrings

- [x] 2.1 Update the docstring of `backend/src/netscanner/vendors/juniper.py` (synthetic values, link to `docs/vendors/juniper-firewall.md`); the rule's code does not change
- [x] 2.2 Update the expected model, version and fragments, and the test names, in:
  - `backend/tests/test_vendor_juniper.py`;
  - `test_api_routes.py`;
  - `test_discovery_lab.py`;
  - `test_snmp_contract.py`.
- [x] 2.3 Move the Juniper and Fortinet product object identifiers in fixtures to the generic ones (design D2):
  - `backend/tests/test_vendor_juniper.py`, `test_store_observations.py`, `test_store_blocks.py`, `test_store_evaluation.py`, `store_lab.py`;
  - the model in `test_lldp_decoding.py`.
  Add a test that `srx-01`'s vendor is still inferred as Juniper with the `enterprise-registry` method
- [x] 2.4 Update `frontend/src/pages.test.tsx` with the synthetic model, version and fragments
- [x] 2.6 Add `lab/sanitize_identity.py` (design D7), the identity step of the anonymisation, with tests in `scripts/tests/test_sanitize_identity.py` built only from synthetic inputs:
  - exact values;
  - unchanged other lines;
  - idempotence;
  - the committed `srx-01.snmprec` unchanged;
  - rejection of other enterprises and missing objects, without printing values.
  Document it in `docs/confidentiality.md` and `lab/README.md`
- [x] 2.5 Run the backend, scripts and frontend suites as uid 1001 with real exit codes

## 3. Documentation

- [x] 3.1 Rename the vendor note to `docs/vendors/juniper-firewall.md` with `git mv`. Rewrite its title, scope and `sysDescr` description without real values (design D5). Update every link
- [x] 3.2 Update, naming devices of the network as "Juniper firewall", "Juniper switches" and "Fortinet firewall" and keeping "Junos" and the hardware traits:
  - `docs/vendors/README.md`;
  - `lab/README.md`;
  - `docs/decisions/snmp-library.md`;
  - `docs/architecture.md`.
- [x] 3.3 In `CHANGELOG.md`:
  - rewrite the earlier entries without the values;
  - add an `[Unreleased]` `### Changed` entry for this change, with no values.

## 4. OpenSpec text

- [x] 4.1 Write the `Purpose` of `openspec/specs/host-location/spec.md`, `snmp-client/spec.md` and `snmp-lab/spec.md` as in design D6
- [x] 4.2 Edit the archived changes in `openspec/changes/archive/` that hold model, release, build-date field, copyright years, product object identifiers or family names for devices of the network. Replace them as in design D5 and update the vendor note's file name and links
- [x] 4.3 Run `openspec validate --all --strict`

## 5. Device identity rule in the confidentiality check

- [x] 5.1 Write the tests first in `scripts/tests/test_check_device_identity.py` (next to `test_check_confidentiality.py`, whose helpers it reuses), building forbidden values at run time:
  - one case per rule in design D4, with the value never printed;
  - the synthetic values allowed;
  - interface names, MIB object identifiers and ordinary versions not reported;
  - findings reported in a staged file and with `--all`.
- [x] 5.2 Implement the rule in `scripts/check_confidentiality.py` (design D4) and update its docstring
- [x] 5.3 Describe the rule in `docs/confidentiality.md`
- [x] 5.4 Run `check_confidentiality.py --all`: 0 findings

## 6. Full checks and closing

- [ ] 6.1 Run every CI step as uid 1001:
  - ruff check and format;
  - backend tests;
  - scripts tests;
  - frontend lint, test and build;
  - headers;
  - confidentiality;
  - gitleaks;
  - `openspec validate --all --strict`.
  Record the number of tests of each suite
- [ ] 6.2 Repeat the B0 searches over all tracked files: 0 hits of real model, release, build-date field and copyright years, and no product object identifier
- [ ] 6.3 Check `lab-dev-01`, `srx-01` and `SRX` are unchanged as labels and the hardware traits are kept

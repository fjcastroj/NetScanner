## 1. Decoding

- [x] 1.1 `mapping.py`: a colon-hexadecimal helper, the text rule of D2 in `text()` (trailing NULs dropped, strict UTF-8, printable or tab, CR and LF, otherwise hexadecimal; `str` input checked too), and `lldp_id()` by subtype (D1). Unit tests for `lldp_id`: IPv4 and IPv6 network addresses, unknown family, wrong length, MAC (six octets and wrong length), valid text, and non-printable bytes. Unit tests for `text()`: invalid UTF-8, control characters, U+FFFD sent as UTF-8, line feeds kept, NUL padding, and non-bytes values.
- [x] 1.2 Check that every caller of `text()` in `mapping.py` and `cdp.py` gets the rule (system group, interfaces, ENTITY-MIB, LLDP local and remote, CDP), with a test that runs every row function over binary values and finds no U+FFFD.

## 2. Identity and neighbour view

- [x] 2.1 `identity.resolve_device`: a stored chassis id containing U+FFFD counts as not reported (D4). Store test: a device stored with a corrupted chassis id, reached again on its address with the correct chassis id, stays one device, gets the new chassis id, and records no conflict.
- [x] 2.2 `neighbor-chassis-address` (D5) in the registry, in `docs/provenance.md` and in the neighbour view. Tests: link by a network-address chassis id alone, agreement with the management-address method (one link with both methods), disagreement (conflict), and a network-address chassis stored as hexadecimal (not applied).
- [x] 2.3 Web: translated name of the new method in `es.json` and `en.json`, and a component test that shows it.

## 3. Lab and end to end

- [x] 3.1 Generator: `lab-ph-01` with chassis id subtype 5 and octets `010a630009`. Regenerate the data and update the manifest, the lab README and the generator test. `srx-01` unchanged.
- [x] 3.2 End-to-end test over the lab: the chassis id of `lab-ph-01` is stored and read as `10.99.0.9`, with subtype networkAddress, through the neighbour view and the API, and no text value in the database contains U+FFFD after the run. The stack test checks the same chassis id through the web port.

## 4. Final checks

- [x] 4.1 Docs: `docs/architecture.md` (decoding rule, hypothesis N3), `docs/provenance.md`, `docs/vendors/README.md` (N3), CHANGELOG.
- [x] 4.2 Full backend suite in Linux in one pass as in CI, frontend (`npm ci`, lint, tests, build), stack test with its own project and port, every hook on all files, `--all` confidentiality and header checks, and `npx @fission-ai/openspec@1.5.0 validate --all --strict`.

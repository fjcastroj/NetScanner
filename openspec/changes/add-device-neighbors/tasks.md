## 1. Lab: new LLDP neighbours of lab-sw-01

- [x] 1.1 In `lab/generate_synthetic.py`, read from `srx-01.snmprec` its `lldpLocChassisIdSubtype`, `lldpLocChassisId`, `lldpLocSysName` and the `ifName` of the interface holding 10.99.0.13. Add the `srx-01` neighbour on `ge-0/0/23` with capabilities `08` and the management address 10.99.0.13 (design D9). Extend `scripts/tests/test_lab_generator.py` to check that these values equal the `srx-01` capture.
- [x] 1.2 Add `lab-ph-01` (`ge-0/0/5`, capabilities `04`, address 10.99.0.9) and `lab-cam-01` (`ge-0/0/6`, capabilities `01`, no `lldpRemManAddrTable` row). Change `lab-ap-01`'s capabilities to `10`. Generator test: the advertised set is {10.99.0.3, 203.0.113.10, 10.99.0.13, 10.99.0.9}, `lab-cam-01` has no address row, and every capability value decodes as in the snmp-lab spec.
- [x] 1.3 Regenerate `lab-sw-01.snmprec`, then run the reproducibility test (two runs byte-identical) and the test that `srx-01.snmprec` is unchanged.
- [x] 1.4 Update `lab/manifest.yaml`: the four `srx-01` derived values in `derived_values`, and the 10.99.0.9 note. Update `lab/README.md`: the new neighbours and what each one models. Extend the manifest test if it lists the derived values.

## 2. Discovery: store what is already read (design D5)

- [x] 2.1 `cdp.neighbor_rows` emits `man_addresses`: `[address]` for type IP with four octets, a confirmed absence when the row was reported without address columns, and nothing for other types or unreported columns. Unit tests for the three cases plus a partial walk.
- [x] 2.2 `store_neighbors` writes the `man_addr` group from `cdpCacheTable` rows that carry the field. No registry change was needed: the `man_addr` group of a CDP entry is written by the same `store_neighbors` call, which already accepts `cdpCacheTable`. Store tests: the address is observed with the CDP query as its source, the confirmed absence reads as `absent`, a row without the field reads as `unknown`, and an invalid address rejects only its row.
- [x] 2.3 `store_neighbor_man_addresses` takes the `lldpRemTable` query of the same run. When the address query is complete, it records a confirmed absence for that run's confirmed LLDP entries that have no address row. Store tests for `ok`, `empty`, `partial`, rejected rows, an entry not confirmed in this run, an entries query of another run (refused), and no entries query.
- [x] 2.4 The engine passes the `lldpRemTable` query id and calls the address store also on `empty` outcomes. Tested with `not_available` and CDP addresses through the scripted agent, `ok` through the lab, and `empty`, `partial` and rejected rows at store level. Those three are not tested through the scripted agent, because it cannot answer one LLDP table as empty while it answers the others. `no_response` and `error` never reach the store: the engine skips them and the store refuses them.
- [x] 2.5 Lab discovery tests: the end-to-end report is unchanged ({`no_response`: 1, `out_of_scope`: 1}), the MIB objects queried per device are the same as before, `lab-cam-01` has its addresses as a confirmed absence, and a run with only `lab-sw-01` as seed at depth 1 records 10.99.0.13 as leading to `srx-01` and 10.99.0.9 as `no_response`, both through LLDP.

## 3. Neighbour view

- [x] 3.1 Capability decoding: LLDP bits in `discovery/mapping.py` and CDP bits in `discovery/cdp.py`, with `bit-N` for undefined bits and no list for invalid hexadecimal. Register `lldp-capabilities-bits` and `cdp-capabilities-bits`, and list them in `docs/provenance.md`, which a test requires for every method. Unit tests for both layouts, including the lab values and `00000009`.
- [x] 3.2 New package `netscanner/neighbors` (`view.py`, see D2 for why it is not in the store): entries through `read_neighbors`, local port state (`mapped`, `unmapped` with failure, or `not_evaluated`) with the mapped interface's id, `ifIndex` and name, subtype names, and the latest query of the three neighbour tables (D7). Tests: port mapped by name in the lab, `no-rule-matched`, `no-interface-with-ifindex` for CDP, never evaluated, a table never queried, a CDP table without response after stored entries, and `not_available` from a stored query record. The scripted agent's `not_available` is checked in discovery (task 2.4), not through the view.
- [x] 3.3 Match (D3): `neighbor-chassis-id` and `neighbor-management-address` registered with version 1, evidence with record ids and compared values, statuses `linked`, `conflict` and `none`, and origin always `inferred`. Tests: `srx-01` linked by both methods, `lab-sw-02` by address only, conflict between methods, a CDP device identifier never compared, a stale record still matching with its last seen time, and "match follows the inventory".
- [x] 3.4 Candidacy (D4): latest discovery or rediscovery run per address, with `reached_via`, `depth`, `found_from` and result (`device`, skip reason or `unresolved`), and the never-candidate reasons. Tests: `out_of_scope` (`lab-ap-01`), `no_response` as a seed and through LLDP (`lab-ph-01`), `no_management_address` (`lab-cam-01`), `auth_failed`, latest run wins, `unresolved` after an interrupted run, `management_addresses_unknown` and `not_recorded`. Polling runs are excluded by the query's kind filter, but there is no test for it: polling runs never record reached devices (collection-records spec), so no fixture can put one in `run_devices`.
- [x] 3.5 Read-only guarantee: reading the neighbours changes no row and records no query or run (fixture test, and the query count around the lab read). Stale and absent entries are still returned and marked.

## 4. API

- [ ] 4.1 `GET /api/devices/{device_id}/neighbors` in the inventory router, with the D8 shape and the existing `group_body`. The device detail response stays unchanged. API tests: 200 for `lab-sw-01` (five entries, two linked with id and name) and for `srx-01` (empty list with table states), 404 with the detail's message for an unknown device, and 401 without a session.
- [ ] 4.2 Check that the route enumeration test in `test_auth.py` lists and protects the new route without being edited, and add an assertion that it is included.

## 5. Web interface

- [ ] 5.1 Types and request in `api.ts`. `DevicePage` loads the neighbours in their own effect with their own error state, so the detail still shows when the request fails.
- [ ] 5.2 Neighbours section (D10): the columns, a link to the matched device marked as inferred, the conflict with candidate links, the candidacy reason with its run and how it was reached, the never-candidate reasons, provenance and evidence on demand, stale and absent markers, and the table states when the list is empty.
- [ ] 5.3 Keys in `es.json` and `en.json` for every new text, subtype, capability, reason and outcome. Capabilities are shown as readable names (switch, router, teléfono, punto de acceso, solo estación…), never hexadecimal. The locale test passes.
- [ ] 5.4 Vitest: linked (`srx-01`), `no_response` (`lab-ph-01`), never a candidate (`lab-cam-01`), conflict, empty list with table states, load error with the rest of the detail visible, and a language switch.

## 6. Stack test, documentation and final checks

- [ ] 6.1 `scripts/stack_test.py` reads the neighbours of `lab-sw-01` through the web port and checks that `srx-01` and `lab-sw-02` are linked. It keeps its own Compose project name and lab data, and removes its containers at the end. Update `scripts/tests/test_stack_test.py`.
- [ ] 6.2 Docs: `docs/architecture.md` (the neighbour view and that it is computed when read), `docs/provenance.md` (match methods, inferred origin, confirmed absence of management addresses), and the hypotheses N1 and N2 wherever the pending vendor hypotheses are listed.
- [ ] 6.3 Run the whole backend suite (pytest), the frontend suite (Vitest, type check and lint), the confidentiality check and the secret scanner, and `npx @fission-ai/openspec@1.5.0 validate --all --strict`.
- [ ] 6.4 CHANGELOG entry for the neighbours view, the CDP and LLDP management address storage, and the lab changes.

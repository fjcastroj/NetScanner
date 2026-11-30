## 1. Lab: lab-sw-03

- [x] 1.1 Generator: `lab-sw-03` at 10.99.0.4 (D9), with its system group, interfaces, address and LLDP local data, local ports, remote table and management addresses; its neighbours `lab-sw-01` (coherent ports), `lab-ap-01` (same chassis id as from `lab-sw-01`) and four phones with capabilities `24` and no management address; and `lab-sw-01`'s new neighbour `lab-sw-03` on `ge-0/0/22`. Generator tests: the reports are mutual with coherent ports, the `lab-ap-01` chassis id is the same from both switches, the phones advertise no address, the output is reproducible and `srx-01` is unchanged.
- [x] 1.2 `docker-compose.lab.yml` (service `lab-sw-03` at 10.99.0.4), manifest, lab README, and the test fixture that serves the lab on local ports. `lab-sw-03` answering is checked by the fixture, which waits until every lab agent answers, and by the end-to-end run, which reaches it and reads its system group. The stack test expectations (four devices, six neighbours of `lab-sw-01`, three linked) and the README follow.
- [x] 1.3 Discovery and API expectations: the end-to-end run discovers four devices with six candidates and the same count per reason; the device list has four devices; `lab-sw-01` has six neighbours, with `srx-01`, `lab-sw-02` and `lab-sw-03` linked. Update the tests that said three devices or five neighbours.

## 2. Neighbour view for every device

- [x] 2.1 `netscanner.neighbors.read_all_neighbors` (D1): the view's own lookups are batched (interfaces, chassis, addresses, run records, names, and the latest neighbour-table query of every device in one `DISTINCT ON` query), with the existing match and candidacy, in one snapshot. `read_device_neighbors` uses it limited to one device. The store's presence lookup (`reading._Reader`) still runs per device and table, as before. Tests: for every lab device the two functions return equal views, a device without entries still gets one, and nothing is written.

## 3. Topology (backend)

- [x] 3.1 `topology-same-chassis` and `topology-mutual-adjacency` in the registry and in `docs/provenance.md`.
- [x] 3.2 `netscanner.topology.build` nodes (D2): managed, unmanaged by LLDP chassis key or CDP device id, by entry without a chassis id, ambiguous on a conflict, no link for a self-match, and LLDP and CDP never merged. Fixture tests for each case: they store entries through the store and read real neighbour views, instead of the database-free fixtures of D10, so the topology rules run on the same views as in production.
- [x] 3.3 Links (D3): ends, merging reports from the same side, confirmed by mutual coherent ports (LLDP port id and subtype, CDP interface name), one-sided links, `mutual_ports_disagree`, local port not mapped, observed existence and inferred remote identity. Fixture tests for each case.
- [x] 3.4 Staleness (D4) and groups (D5): staleness of links, nodes, managed nodes and groups; group criterion, kind order (telephone before switch), threshold 3, nodes of two devices excluded, ambiguous nodes excluded. Fixture tests.
- [x] 3.5 Neighbour table states on managed nodes (`ok`, `empty`, `not_available`, `no_response`, never queried). Tests: `srx-01` empty in the lab, and `not_available` and `no_response` from fixtures and the scripted agent.
- [x] 3.6 Lab end to end: the five cases of D9, including the stale case with a second run that excludes `lab-sw-03` and a short staleness period, and no query sent by the read.
- [x] 3.7 Managed devices without adjacencies (D2): every device is a node, marked `isolated` when no link touches it. Tests: `srx-01` discovered alone (only seed, depth 0) is isolated with LLDP state `empty`; in the end-to-end run it is not isolated, because `lab-sw-01` reports it.

## 4. API

- [x] 4.1 `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` (5000, from 100 to 50000) in the settings and `.env.example`, with validation tests.
- [x] 4.2 `GET /api/topology` with the D6 shape. API tests: 200 on the lab, 422 `topology_limit` with a small ceiling (count and ceiling, no nodes), and 401 without a session. Check that the route enumeration test lists and protects the route, and assert it.

## 5. Web

- [x] 5.1 Add `cytoscape` at exactly `3.35.0` to `package.json` and the lock file, imported dynamically by the topology page only. Check the separate chunk in the build output. Done: one package, no dependencies; the build emits `cytoscape.esm-*.js` (441.7 kB, 139.7 kB gzip) apart from the main chunk.
- [x] 5.2 `toElements(topology, {hideStale, expanded})`: node and link classes, groups collapsed by default and expanded, stale elements hidden or marked. Unit tests.
- [x] 5.3 Topology page (D8): route and navigation entry, controls (stale filter, expand and collapse all, zoom and fit), map with `role="img"` and a label with the counts, legend by shape and line style, detail panel for every element type with a link to the device detail, and a table of nodes and links synchronised with the map. "Show evidence" is a link from each supporting entry to the detail page of the device that reported it, whose neighbours section already shows the full evidence, rather than a second copy of that view in the panel.
- [x] 5.4 Keys in `es.json` and `en.json` for every text, kind, class, state and method. The locale test passes.
- [x] 5.5 Vitest, with `cytoscape` mocked: an isolated managed node with "sin adyacencias conocidas" / "no known adjacencies" on the map, in the table and in its panel; confirmed and one-sided styles, managed node panel with its link, link panel, collapsed group and expansion, stale filter on the map and the table, keyboard focus order of the controls and table selection, the `topology_limit` message, and a language switch.

## 6. Stack test, documentation and final checks

- [ ] 6.1 Stack test: four lab devices (`LAB_DEVICES`), the neighbours of `lab-sw-01` (six, three linked), and the topology through the web port (four managed nodes, the confirmed link `lab-sw-01`–`lab-sw-03`, the phone group of four). Own Compose project name and port, containers removed at the end. Update `scripts/tests/test_stack_test.py`.
- [ ] 6.2 Docs: `docs/architecture.md` (topology package, rules, size and ceiling, hypothesis T1), `docs/provenance.md` (the two methods), `docs/vendors/README.md` (T1), `README.md` (the stack test step, and Cytoscape.js among the dependencies with its licence), and CHANGELOG.
- [ ] 6.3 Full backend suite in Linux in one pass as in CI, frontend (`npm ci`, lint, tests, build), stack test, every hook on all files, `--all` confidentiality and header checks, and `npx @fission-ai/openspec@1.5.0 validate --all --strict`.

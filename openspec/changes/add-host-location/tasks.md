Each group ends with a review stop: run the group's tests, the hooks (in the Linux container) and the scripts suite, report, and wait for approval before starting the next group. One commit per group.

## 1. Lab cases

- [x] 1.1 Extend `lab/generate_synthetic.py` with the forwarding cases of design D14, drawing no new random value:
  - the `lab-sw-02` hosts on `lab-sw-01` bridge port 25, which becomes the aggregate `ae0`;
  - two further `srx-01` ARP hosts, chosen deterministically, only on `ge-0/0/23`;
  - the first `lab-sw-01` host also in filtering database 3 on `ge-0/0/21`;
  - the logical unit `ge-0/0/23.0` (`ifIndex` 550, written with fixed values), bridge port 24 pointing to it, and `lab-sw-01`'s `ifStackTable` rows (design D16);
  - the aggregate `ae0` (`ifIndex` 560, `ifType` 161, written with fixed values), members `ge-0/0/24` and `ge-0/0/25` through active `ifStackTable` rows, bridge port 25 pointing to it, bridge port 26 removed and `dot1dBaseNumPorts` 25 (design D14);
  - `lab-sw-02`'s MAC address no longer learned on bridge port 25, so `ae0` has no `managed_mac` signal (design D14).

  Regenerate `lab-sw-01` and `lab-sw-02`. Add tests:
  - only the lines of the new cases change against the previous output;
  - bridge port 24 points to 550, `ifStackTable` holds `550.524` active, and LLDP still reports `srx-01` on `ge-0/0/23`;
  - bridge port 25 points to 560 of `ifType` 161, `ifStackTable` holds `560.525` and `560.526` active, there is no bridge port 26, LLDP still reports `lab-sw-02` on `ge-0/0/24`, and no learned entry of `lab-sw-01` holds a `lab-sw-02` MAC address;
  - `lab-sw-02` has no `ifStackTable` row;
  - `srx-01`'s hash is unchanged;
  - every learned MAC address has an `srx-01` ARP entry;
  - the `self` and `mgmt` entries are present;
  - two runs give byte-identical files
- [x] 1.2 Update `lab/manifest.yaml` (the new entries, the logical unit and the aggregate as synthetic, MAC and IP addresses derived from `srx-01`) and `lab/README.md` (the location cases, the logical unit, the aggregate and their expected results). Extend the manifest tests with the new counts, and update every existing test that counts `lab-sw-01`'s interfaces or bridge ports, or reads its bridge ports 24 to 26
- [x] 1.3 **Review stop.** Lab tests and scripts suite green; report the cases and the diff summary of the data files

## 2. Row limit per walk and settings

- [x] 2.1 Add an optional per-walk row limit to `walk_table` in `snmp/walker.py` and the client interface; the lower of it and `NETSCANNER_SNMP_MAX_ROWS` applies. Add tests: below the global limit, above it, a silent agent, a table not available, with both client implementations
- [x] 2.2 Add `NETSCANNER_FDB_MAX_ROWS` and `NETSCANNER_HOST_RETENTION` to `core/config.py` with the ranges of design D15, cross-checked against `NETSCANNER_SNMP_MAX_ROWS` and `NETSCANNER_STALE_AFTER`. Errors name the setting without echoing the value. Add tests for defaults, each bound and each cross-check
- [x] 2.3 Add the `x-host-env` anchor to `docker-compose.yml` for `api` and `collector`, and the settings to `.env.example`. Add deployment tests with values other than the defaults, with defaults, and with `migrate` receiving neither
- [x] 2.4 **Review stop.** Backend suite on Linux green; report

## 3. Storage, methods and provenance

- [x] 3.1 Write migration `0010_host_location.py`:
  - `fdb_entries` with the four groups `entry`, `port_map`, `vlan_map` and `stack_map` (`port_if_index`, `port_interface_id`, `stack_failure`), the unique key `(device_id, fdb_id, mac_address, bridge_port)` with nulls not distinct, checks on VLAN range and failure reasons, and an index on `mac_address`;
  - `fdb_attempts` (`run_id`, `device_id`, `status`, `query_id`, `detail`, `recorded_at`), unique per run and device, with checks on status and the query of the same device (design D17);
  - `aggregate_members` (`device_id`, `aggregate_interface_id`, `member_if_index`, nullable `member_interface_id`, one observed group), unique per device, aggregate and member `ifIndex` (design D16);
  - indexes on `ip_mac_entries (mac_address)` and `(ip_address)`.

  Mirror it in `store/models.py`. Add migration tests:
  - upgrade, downgrade and every check;
  - two rows that differ only in bridge port are accepted;
  - a repeated (device, missing filtering database, MAC address, bridge port) is refused;
  - a repeated (device, aggregate, member `ifIndex`) is refused.

  Update the schema tests
- [x] 3.2 Add `IF-MIB::ifStackTable` (column `ifStackStatus`) to `snmp/tables.py` and to the store's MIB object list. Register the methods `fdb-bridge-port-ifindex`, `fdb-id-vlan` and `fdb-ifstack-lower-layer` (observed), and `host-port-role`, `host-location-access-port` and `host-location-candidates` (inferred), with assumptions and versions. Add `fdb_entries` and `aggregate_members` to the record tables of `store/evidence.py`. Document the methods in `docs/provenance.md`. Add tests: the registry, evidence citing a forwarding entry with a snapshot, and an observed translation with a snapshot rejected
- [x] 3.3 **Review stop.** Backend suite on Linux green; report

## 4. Forwarding entries: mapping and storage

- [x] 4.1 Add to `discovery/mapping.py` the row builders for `dot1qTpFdbTable` (index: filtering database and MAC address), `dot1dTpFdbTable` (index: MAC address), `dot1dBasePortTable`, `ifStackTable` (index: higher and lower layer, keeping `ifStackStatus`) and `dot1qVlanCurrentTable` (index: time mark and VLAN). Add tests with well-formed rows, short indexes and missing columns, and `ifStackTable` rows that are `active`, `notInService`, `notReady`, of an invalid status, with higher layer 0 and with lower layer 0
- [x] 4.2 Add `store_fdb` to `store/observations.py` and `Store`, following design D3:
  - learned entries only, with the others counted per status;
  - multicast MAC addresses rejected;
  - the port translation with `bridge_port_zero`, `bridge_port_not_mapped` and `interface_unknown`;
  - the VLAN translation with `bridge_mib`, `fdb_id_not_mapped`, `fdb_id_shared` and `vlan_table_unavailable`;
  - the stack translation of design D16, as a pure function from the stack rows and the interfaces:
    - active rows only; higher layer 0 ignored; lower layer 0 only as the end;
    - several active lower layers stop the walk, as an aggregate only when `ifType` is `ieee8023adLag`, otherwise with `stack_branch_ambiguous`;
    - `stack_table_unavailable`, `stack_incomplete`, `lower_layer_unknown` and `stack_loop`;
  - the key with the bridge port: a MAC address on a new bridge port gets a new row;
  - presence through the latest complete walk;
  - `store_aggregate_members`: one observed row per active stack row whose higher layer is `ieee8023adLag` and whose lower layer is not 0, citing the `ifStackTable` query, with presence through the latest complete walk.

  Add a test for each of these:
  - every status and every failure reason, stack reasons included;
  - a logical unit over a physical port;
  - a logical unit over an `ieee8023adLag` aggregate;
  - an ambiguous branch on another `ifType`;
  - a `notInService` relation ignored;
  - rows with higher layer 0 and lower layer 0;
  - a port without stack rows;
  - a repeated walk;
  - a MAC address that moves to another bridge port of the same switch: two rows, only the new one present after the next complete walk;
  - an entry that disappears from a complete walk;
  - aggregate members: stored from active rows only, a `notInService` member row not stored, a member gone from a later complete walk no longer present, members kept present after a `partial` walk
- [x] 4.3 **Review stop.** Backend suite on Linux green; report

## 5. Discovery of the forwarding tables

- [x] 5.1 Extend `discovery/engine.py` with design D1:
  - the bridge port gate;
  - the `ifStackStatus` column of `ifStackTable`, on bridges only;
  - `dot1qTpFdbTable`, falling back to `dot1dTpFdbTable`;
  - the `dot1qVlanFdbId` column only when Q-BRIDGE-MIB gave rows;
  - `NETSCANNER_FDB_MAX_ROWS` on both forwarding walks;
  - `fdb_max_rows` and `fdb_row_limits` in the run summary (design D2);
  - one `fdb_attempts` row per attempted device (design D17): `complete`, `partial`, `no_response` (including a candidate that does not answer and is a stored address of exactly one device), `skipped` with the limit, `error`, `not_available` and `not_bridge`.

  Add tests with the scripted agent for each table outcome, for the forwarding tables and for `ifStackTable`: `ok`, `empty`, `not_available`, `no_response`, `partial` by row limit, and the budget running out before these tables. Each test also checks the attempt status it records
- [x] 5.2 Add a lab discovery test, over snmpsim, covering:
  - `lab-sw-01` (Q-BRIDGE, VLANs, `self` and `mgmt` discarded, bridge port 24 stored with port `ge-0/0/23` through `ifStackTable`, bridge port 25 stored on `ae0` without `stack_failure`, and the members of `ae0` stored);
  - `lab-sw-02` (BRIDGE-MIB fallback, VLAN reason `bridge_mib`; `dot1qTpFdbTable` and `ifStackTable` `empty` under snmpsim, so no stack reason: design D1, lab limitation);
  - `lab-sw-03` (both forwarding tables `empty` under snmpsim, attempt `complete` without rows);
  - `srx-01` (no forwarding table read after the gate).

  Update the collection-per-device test for the new queries
- [x] 5.3 **Review stop.** Backend suite on Linux green; report the lab run's query outcomes per device

## 6. Inventory, port roles and locations

- [x] 6.1 Add `netscanner/hosts/roles.py`: a pure function from a port's present neighbour entries, the topology link ends and the managed MAC addresses to its role, signals and evidence (design D6). The role is computed on the port after the stack translation. Add tests for each signal, for a phone with a PC port, for an access point, for an unknown port, for a logical unit whose physical port has the neighbour, and for no signal. Add the aggregate rule tests (design D6, D16):
  - a managed LLDP neighbour on a member makes the aggregate `infrastructure`, and the evidence cites the LLDP signal contributed by that member;
  - the same fixture without that LLDP entry, and with no other signal on the aggregate or its members, gives a different role (`access`);
  - no signal and a `partial` (or unanswered) `ifStackTable` walk give `unknown` with `aggregate_members_unknown`;
  - no signal and no present member give `unknown`;
  - no signal and members established by a complete walk give `access`
- [x] 6.2 Add `netscanner/hosts/location.py`: a pure function from a host's sightings, already split into confirmed and unconfirmed with their attempts and roles, to kind, method, reason, candidates, unconfirmed sightings, flags and evidence (design D7, D17). Add tests:
  - each row of the D7 table, `no_confirmed_sighting` included;
  - the same port in two VLANs, and two logical units of one physical port;
  - one switch confirmed and another `no_response`;
  - the three unconfirmed cases of design D17: an earlier sighting on an `access` or `unknown` port (`probable`, `unconfirmed_alternative`, the sighting listed apart), on an `infrastructure` port (kind kept, only `unconfirmed_devices`), and no earlier sighting (only `unconfirmed_devices`);
  - a device that never had a `complete` attempt (always `not_available` or `not_bridge`) gives neither `unconfirmed_devices` nor `unconfirmed_alternative`;
  - a switch `skipped` by the budget;
  - a `partial` attempt that refreshed the entry;
  - an entry that is not stale but not confirmed;
  - confirmed sightings from different runs (`mixed_runs`, still `direct`);
  - `stack_unverified` and `stale`
- [x] 6.3 Add `netscanner/hosts/inventory.py`, the read-only transaction that:
  - gathers the forwarding entries, the IP-MAC entries and each device's latest attempt and latest complete attempt;
  - classifies each sighting as confirmed or unconfirmed (design D17);
  - excludes managed MAC addresses and `local` entries;
  - loads the present aggregate members and each device's latest `ifStackTable` query, and computes roles only for the ports involved;
  - returns hosts with addresses, VLANs, first and last observation, location and history (design D5, D8).

  On the lab run, `ae0` is `infrastructure` only through the LLDP signal of `ge-0/0/24`, and no location names `lab-sw-03` in `unconfirmed_devices`.

  Add database tests on the lab run for every case of design D14, including the search by an IP address from `srx-01`'s ARP table. Add tests on two runs:
  - a MAC address that moves to another port of the same switch: the location uses the new port, and the history shows both;
  - a second run where `lab-sw-02` does not answer: its sightings become unconfirmed, and the locations carry `unconfirmed_devices`. The `lab-sw-02` hosts are confirmed only on `ae0`, an infrastructure port, so they would not be direct without `lab-sw-02`: they stay `probable` with `only_infrastructure_ports`, and their `lab-sw-02` access port is listed apart as an unconfirmed candidate with reason `no_response` (design D7, D17). A host that would otherwise be direct is `probable` with `unconfirmed_alternative`, which the unit tests of 6.2 cover;
  - a run that does not attempt one switch (excluded, so it records no attempt), so locations combine runs and carry `mixed_runs`. A switch skipped by the budget records a `skipped` attempt and becomes unconfirmed instead (D17), which the unit tests of 6.2 cover
- [x] 6.4 **Review stop.** Backend suite on Linux green; report the location of every lab case

## 7. Retention and evaluation snapshots

- [x] 7.1 Add the hourly host-data retention to the collector, in batches, with the exact scope of design D9. Add tests that it deletes exactly this, and nothing more:
  - deleted: end-host forwarding entries and end-host IP-MAC entries (`dynamic`, `static`, `other`) older than the retention;
  - kept: those inside the retention, including stale ones;
  - kept: IP-MAC entries of type `local` and entries holding a managed device's MAC address, however old;
  - kept: one old forwarding entry per bridge port of a moved host, until each is past the limit on its own;
  - in a snapshot of a run closed before the limit: `fdb`, `host_locations` and the end-host IP-MAC entries removed, `host_data_removed_at` set, and devices, interfaces, neighbours, `local` IP-MAC entries and run figures unchanged (compared field by field);
  - the same in a version 1 snapshot: its end-host IP-MAC entries removed, `host_data_removed_at` set, schema version 1 and everything else unchanged;
  - a snapshot without any end-host data is unchanged and gets no `host_data_removed_at`;
  - a snapshot of a run inside the limit is unchanged;
  - devices, interfaces, addresses, neighbour entries, runs, queries and `fdb_attempts` unchanged (row counts and contents)
- [x] 7.2 Move evaluation snapshots to schema version 2, with `fdb` and the run's `fdb_attempts` row per device, and `host_locations` with confirmed and unconfirmed sightings (design D13), keeping version 1 readable. The reader returns `host_data`: `removed` with `host_data_removed_at`; `present` when any end-host data is held (forwarding entries, locations or end-host IP-MAC entries), whatever the version; `none_collected` only without any end-host data. Add tests: a snapshot after the lab run, a host moved by a later run, a version 1 snapshot read back with end-host IP-MAC entries (`present`) and without them (`none_collected`), a purged version 2 snapshot and a purged version 1 snapshot (both `removed` with their time), a version 2 snapshot with only `local` IP-MAC entries (`none_collected`), and a version 2 snapshot without forwarding entries or locations but with end-host IP-MAC entries (`present`)
- [x] 7.3 **Review stop.** Backend suite on Linux green; report

## 8. API and personal data

- [ ] 8.1 Add `api/routes/hosts.py` with `POST /api/hosts/search`, `POST /api/hosts/detail` and `GET /api/devices/{id}/hosts` (design D11), with the query parser for IP and MAC address forms. Add tests:
  - every scenario of the inventory-api delta;
  - session required on every route;
  - cross-site check on the `POST` routes;
  - `no-store`;
  - paging
- [ ] 8.2 Make 422 answers on these routes name the field and code without the value, and add the log test of design D10: a lab discovery and every host route, with logs captured at DEBUG, then a scan for the lab host addresses used, which finds none
- [ ] 8.3 **Review stop.** Backend suite on Linux green; report

## 9. Web interface

- [ ] 9.1 Add API types and `HostsPage.tsx` (route `/hosts`, navigation entry):
  - search kept in state;
  - the table with direct/probable and observed/inferred marks;
  - the detail panel with evidence, reason in words, flags and history;
  - the invalid-search message.

  Add es and en texts. Add component tests for every scenario of the web-ui delta, in both languages
- [ ] 9.2 Add the "Hosts per port" section to `DevicePage.tsx`, with the port roles, the number of hosts per port, the hosts, and the bridge, stack and forwarding table states. Add component tests for an access switch, a switch without Q-BRIDGE-MIB and `ifStackTable`, tables not available, and the `stack_unverified` text in both languages
- [ ] 9.3 **Review stop.** Frontend lint, tests and build on Linux green; screenshots of the page and the device section from the lab stack (lab data only), kept outside the repository; report

## 10. Stack test, documentation and full suite

- [ ] 10.1 Extend `scripts/stack_test.py` with the host checks of the deployment delta (the host only on the uplink is probable on `ge-0/0/23`, which needs the `ifStackTable` translation), including the scan of the `api`, `collector` and `web` logs for the host addresses used. Add unit tests for its new helper functions
- [ ] 10.2 Update the documentation:
  - README: end hosts, the two settings (retention P30D, to be confirmed with the organisation), and the personal data note: the exact list of what is stored about a host (design D10), the exact scope of the retention (design D9: end-host entries, not `local` ones or managed MAC addresses; in snapshots only the end-host parts), and that nothing reaches logs or URLs;
  - `docs/architecture.md`: a section on host location with the rules, roles, the `ifStackTable` translation, load, and the known limitations (ports with many MAC addresses and no neighbour; locations as of the latest discovery run, with periodic collection as later work);
  - `docs/vendors/README.md`: hypotheses HL1 to HL8 as Pending (HL8: Junos LLDP neighbours on aggregate members, to check on the real switch);
  - CHANGELOG
- [ ] 10.3 Run the full suite on Linux in one pass, mounted like CI (backend, scripts, frontend), the stack test, and `npx @fission-ai/openspec@1.5.0 validate --all --strict`
- [ ] 10.4 **Review stop.** Report the results and wait for approval before archiving

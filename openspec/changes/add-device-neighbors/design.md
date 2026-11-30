# Design

## Context

Discovery already walks `lldpRemTable`, `lldpRemManAddrTable`,
`lldpLocPortTable` and `cdpCacheTable` on every device it reaches, and
stores the entries in `neighbor_entries` with three provenance groups:
`entry`, `man_addr` and `local_map`. The store can already read them
(`read_neighbors`), but no route or screen uses that. This change turns
those stored rows into a view, adding no query and no table.

Facts from the code that shape this design:

| Fact | Consequence |
|------|-------------|
| `run_devices` records each candidate by `(run_id, target_address)` with `reached_via`, `depth` and `found_from_device_id`, but no reference to the neighbour entry that advertised it | The candidacy of a neighbour is found through its advertised addresses (D4) |
| The engine records an address once per run, at its first appearance. Later sightings (another neighbour, a seed) are dropped silently | The candidacy result may come from a record that was not created by this neighbour, so the response says how the address was reached (D4) |
| `cdp.neighbor_rows` does not emit management addresses, and `cdp.addresses` uses them only as candidates | CDP entries never have a `man_addr` group, contrary to the network-observations requirement (D5) |
| `store_neighbor_man_addresses` updates only the entries that have rows, and the engine does not call it when the outcome is `empty` | "Advertises no address" cannot be told apart from "addresses never read" (D5) |
| `remote_capabilities` holds the raw hexadecimal string: `lldpRemSysCapEnabled` for LLDP, `cdpCacheCapabilities` for CDP. The two use different bit layouts | Decoding depends on the protocol and is done when reading (D6) |
| `devices` stores `chassis_id_subtype` and `chassis_id` using the same `lldp_id` formatting as `remote_chassis_id` (MAC subtypes in colon notation) | Chassis identifiers can be compared as stored text with their subtype (D3) |
| Identity resolutions are always `inferred` (CHECK `always_inferred`), because chassis identifiers and addresses are not guaranteed to be unique or stable | A neighbour-to-device match cannot be stronger than identity itself: it is inferred (D3) |
| The device detail already returns 259 interfaces for `srx-01`. Monitoring state is loaded by a second request | The neighbours have their own route and request (D1) |
| `lab-sw-01` has two LLDP neighbours: `lab-sw-02` (10.99.0.3) and `lab-ap-01` (203.0.113.10). `srx-01` and `lab-sw-02` have none, and the lab has no CDP | The lab lacks a link by chassis identifier, a silent neighbour and a neighbour without an address (D9) |
| `lab-ap-01` has capabilities `04`, which is bit 5 in `LldpSystemCapabilitiesMap` (telephone), not wlanAccessPoint (bit 3, `10`) | The synthetic value is corrected (D9) |

## Goals / Non-Goals

**Goals:** a neighbours view per device that shows every LLDP and CDP entry
with its provenance, links each entry to the inventory only with explained
and inferred evidence, explains every unlinked neighbour from what discovery
recorded, and tells empty tables apart from missing or silent ones. All of
it is built from stored data, with no new query.

**Non-Goals:** topology links and the map (RF-19 to RF-21), stored matches,
FDB- or IP-MAC-based inferences, new queries, alerts, and CDP in the lab.

## Decisions

### D1. Neighbours on their own route — Decision
`GET /api/devices/{device_id}/neighbors`, in the inventory router, with the
same `Svc` dependency as the other routes. The global session dependency
and the route enumeration test cover it with no extra code. The detail
route does not change.

Reasons:
- **Cost.** Reading neighbours needs more lookups than the detail: the
  entries, the local interfaces, devices by chassis identifier, addresses,
  `run_devices` with their runs, and the latest query of three tables.
  Adding them to the detail would slow every detail request, even when the
  administrator only wants the interfaces.
- **Failure isolation.** The page already loads monitoring separately. If
  the neighbour request fails, the rest of the detail still shows (web-ui
  scenario).
- **Future reuse.** Iteration 3 needs the same per-entry view to build
  links, and can call the reading function without the detail.

Alternatives: a `neighbors` key in the detail (discarded for the reasons
above); a global `GET /api/neighbors` with filters (discarded: no screen
needs it yet, and it would need pagination and filters to be designed now).

There is no pagination. The entries per device are bounded by its ports
times their neighbours, and LLDP keeps few entries per port. This is
revisited if the evaluation shows devices with hundreds of entries.

### D2. Match and candidacy computed when reading, not stored — Decision
A new package `netscanner/neighbors` (`view.py`) builds the view from one
read transaction (`REPEATABLE READ`): `read_neighbors` (existing), then
batched lookups. Nothing is written. It sits outside `netscanner.store`
because it uses the protocol decodings of `netscanner.discovery` (D6), and
the store depends on neither `discovery` nor `snmp`. The precedent is
`netscanner.polling.series`, which the monitoring routes call the same way.

Reasons:
- The match depends on the current inventory. A device discovered
  tomorrow must link today's entry without a recomputation step (spec
  scenario "Match follows the inventory"). Presence and staleness are
  already computed this way.
- Storing matches with provenance would be a link table. That is the
  topology iteration's job (RF-19, RF-20), with its own decisions about
  one-sided links, conflicts and history. Storing a weaker version now
  would have to be migrated or thrown away.
- The data-provenance rule "inferred data is stored with method and
  evidence" applies to stored data. A computed match returns the same
  information, with origin, method, version and an evidence snapshot made of
  record identifiers and the compared values, in every response. It is
  never persisted, so it can never become stale silently.

Alternatives: a `neighbor_matches` table filled at the end of each run
(discarded: stale as soon as the inventory changes, needs a migration, and
overlaps with topology); a materialised view (discarded: the same staleness,
plus refresh timing).

### D3. Two match methods, always inferred — Decision
| Method (version 1) | Applies to | Rule | Evidence |
|---|---|---|---|
| `neighbor-chassis-id` | LLDP entries with `entry` group | `(remote_chassis_id_subtype, remote_chassis_id)` equals `(chassis_id_subtype, chassis_id)` of a device | entry id, device id, subtype, identifier, the device's chassis query id |
| `neighbor-management-address` | LLDP and CDP entries with addresses | an advertised address equals an address in `device_addresses` (either source) | entry id, address, `device_addresses` row id, its source and last seen time |

Every matched device is collected with its methods.
- One device: `status: linked`.
- More than one device: `status: conflict`, listing every candidate device
  and its evidence, with no link.
- None: `status: none`, and the candidacy result applies (D4).

The origin is always `inferred`. The chassis identifier is an observed
value, but the data-provenance spec says an observed value "does not by
itself establish that it is stable or unique", and identity resolutions are
inferred for the same reason. An address is not a permanent identity
either. The methods go in the registry with their versions, like the other
methods, although their results are not stored.

Stale records still match. The evidence carries the last seen time of the
record used, so the interface can show that a match rests on old data. A
match is never hidden because its source is old (RF-30: stale data is not
deleted or modified).

Alternatives:
- Treating a chassis-id match as observed (discarded: it contradicts the
  data-provenance rule above).
- Matching a CDP device identifier with `sys_name` or with the chassis
  identifier (discarded: CDP device identifiers are free text, often a name
  with a domain or a serial, and no rule says when they coincide).
- Matching the chassis MAC against interface physical addresses or IP-MAC
  entries (discarded: a heuristic about which MAC a vendor uses for the
  chassis. It belongs to topology inference, RF-20, with its own evidence).

**Hypothesis N1:** on real Juniper and Fortinet devices, the LLDP chassis
identifier a device advertises to its neighbours is the same subtype and
value as its own `lldpLocChassisId`. To verify in OE6: for each pair of
discovered devices that see each other, compare the neighbour's
`remote_chassis_id` with the device's stored `chassis_id`, and record the
model and firmware of each. Until then, a missing chassis match is not
evidence against a link: the address method still applies.

**Hypothesis N2:** the management address that a FortiSwitch or a Juniper
device advertises over LLDP is one of the addresses in its own address
table, or the one discovery reached it on. To verify in OE6: list linked
and unlinked neighbours whose advertised address answered, and check
whether the address appears in the device's address table.

### D4. Candidacy from `run_devices` by address — Decision
For an entry with no link, and with a `man_addr` group that holds
addresses, the module reads every `run_devices` row whose `target_address`
is one of those addresses. It joins the rows with `collection_runs` of kind
`discovery` or `rediscovery`, and keeps per address the row of the latest
run, ordered by `requested_at` then `id`. Each address returns:
- the run's id and status;
- `reached_via`, `depth` and `found_from_device_id`;
- a result: `device` with its id when the row has one, the `skip_reason`
  when it has one, or `unresolved` when it has neither (run pending,
  running, interrupted or failed before reaching the address).

When no row exists for any address, one reason is returned:

| Reason | Condition |
|---|---|
| `no_management_address` | the `man_addr` group exists and its field is a confirmed absence (D5) |
| `management_addresses_unknown` | no `man_addr` group, or the field was never retrieved |
| `not_recorded` | addresses are known, but no run has a row for any of them (candidate limit reached, or the entry was stored by a run whose records were not kept) |

The result is reported per address, and the record may have been created
by a different source than this neighbour: an earlier seed, another
neighbour, or IP-MAC. The response shows `reached_via` and `found_from` so
the interface can say "considered as a seed" instead of implying that this
neighbour was followed. That is what happens with 10.99.0.9 in the
end-to-end lab run.

Alternatives: adding `neighbor_entry_id` to `run_devices` (discarded: it
needs a migration and gives old runs nothing, and one address can be
advertised by several entries while the engine records it only once);
looking only at the run that last confirmed the entry (discarded: a later
run with other seeds may have recorded the address, and the latest result
is the useful one).

### D5. Store what is already read: CDP addresses and LLDP absence — Decision
No new query. Both changes affect how existing query results are stored.

**LLDP.** `store_neighbor_man_addresses` gets the run's `lldpRemTable`
query as context. When the `lldpRemManAddrTable` query is complete
(outcome `ok` or `empty`, no rejected rows), every LLDP entry of the device
whose `entry` group was confirmed by that `lldpRemTable` query, and that
has no address row, gets the `man_addr` field as a confirmed absence
(`NULL` with the group's provenance). The field state is then `absent`, as
in the existing provenance convention. The engine calls the store function
for `empty` outcomes too, which today skip storage. Partial,
`not_available`, `no_response` and `error` results confirm no absence.
Entries not confirmed in this run are not touched: an old entry that the
current `lldpRemTable` did not return cannot be judged by the current
address table.

**CDP.** `cdp.neighbor_rows` emits `man_addresses` from
`cdpCacheAddressType` and `cdpCacheAddress`:
- `[address]` when the type is IP (1) and the address has four octets;
- a confirmed absence when the query reported the row and neither column;
- nothing (not retrieved) for other types or lengths, or when the columns
  were not reported (partial walk).

`store_neighbors` writes the `man_addr` group from the same query when the
row carries the field. The registry allows `CISCO-CDP-MIB::cdpCacheTable`
as a source of the `man_addr` group. Candidates keep coming from
`cdp.addresses`, which applies the same rule, so the candidate set does not
change.

Alternatives: deriving "no address" at read time from query outcomes
(discarded: it would mean rebuilding which entries each query covered, which
the provenance model already records as a confirmed absence); a separate
store call for CDP addresses (discarded: the values come from the same
query and row, so one call keeps them consistent).

### D6. Capability decoding when reading, per protocol — Decision
The stored raw hexadecimal string stays as it is, and the view adds a
decoded list.
- **LLDP** (`LldpSystemCapabilitiesMap`, BITS, most significant bit
  first): `other`, `repeater`, `bridge`, `wlanAccessPoint`, `router`,
  `telephone`, `docsisCableDevice`, `stationOnly`. The rule goes in
  `discovery/mapping.py`, next to the other LLDP rules.
- **CDP** (`cdpCacheCapabilities`, a 32-bit value, least significant bit
  first): `router`, `transparentBridge`, `sourceRouteBridge`, `switch`,
  `host`, `igmp`, `repeater`. The rule goes in `discovery/cdp.py` (RNF-08).
- A set bit with no name is returned as `bit-N`. A value that is not valid
  hexadecimal returns no decoded list.

Decoding follows the MIB definition, so it is observed (data-provenance
"Observed data"), with method `lldp-capabilities-bits` or
`cdp-capabilities-bits` in the registry.

Alternatives: storing the decoded names (discarded: it needs a migration,
and the raw value is the observation).

### D7. State of the neighbour tables — Decision
For each of the three tables, the latest query on the device, ordered by
`started_at` then `id`, read through the existing index
`ix_snmp_queries_latest`. The response gives its outcome, indicator, time
and run, or `null` when the table was never queried. This applies RF-06 to
the view: an empty list means something different after `empty`,
`not_available` or `no_response`.

### D8. Response shape — Decision
```
{
  "device_id": 2,
  "tables": {"LLDP-MIB::lldpRemTable": {"outcome": "ok", "indicator": null, "at": "...", "run_id": 1, "query_id": 40}, ...},
  "items": [{
    "id": 7, "protocol": "lldp", "local_port_num": 24, "remote_index": 3,
    "groups": {"entry": <group_body>, "man_addr": <group_body>, "local_map": <group_body>},
    "local_port": {"state": "mapped|unmapped|not_evaluated", "interface_id": 31, "if_index": 524, "if_name": "ge-0/0/23", "failure": null},
    "chassis_subtype_name": "macAddress", "port_subtype_name": "interfaceName",
    "capabilities": {"raw": "08", "names": ["router"], "origin": "observed", "method": "lldp-capabilities-bits"},
    "match": {"status": "linked|conflict|none", "origin": "inferred",
              "devices": [{"id": 1, "name": "...", "methods": [{"method": "neighbor-chassis-id", "version": 1, "evidence": {...}}]}]},
    "man_addresses": ["10.99.0.13"] | [] | null,
    "candidacy": null | {"addresses": [{"address": "10.99.0.9", "result": "no_response", "run_id": 1, "run_status": "completed", "run_requested_at": "...", "reached_via": "seed", "depth": 0, "found_from": null | {"id": 2, "name": "..."}, "device": null | {"id": 3, "name": "..."}}], "reason": null | "no_management_address" | ...}
  }]
}
```
`group_body` is the existing helper of the inventory routes, so the
provenance fields match the detail exactly. `candidacy` is present only
when `match.status` is `none`.

### D9. Lab additions in `lab-sw-01` only — Decision
`generate_synthetic.py` adds three entries to the `neighbors` list of
`lab-sw-01`. Its fixed seed keeps the output byte-identical between runs.

| Local port | Remote | Chassis | Port id | Capabilities | Management address |
|---|---|---|---|---|---|
| `ge-0/0/23` (uplink) | `srx-01` | `srx-01`'s `lldpLocChassisIdSubtype` and `lldpLocChassisId` (derived) | `ifName` of the `srx-01` interface holding 10.99.0.13, subtype interfaceName (derived) | `08` router | 10.99.0.13 (derived) |
| `ge-0/0/5` | `lab-ph-01` | invented `020000aa04NN` | `eth0` | `04` telephone | 10.99.0.9 (no agent) |
| `ge-0/0/6` | `lab-cam-01` | invented `020000aa05NN` | `eth0` | `01` stationOnly | none: no `lldpRemManAddrTable` row |

`lab-ap-01`'s capabilities change from `04` to `10` (wlanAccessPoint), so
that its decoded value matches its role. The `srx-01` values are read from
`srx-01.snmprec` by the generator, as the IP-MAC derived values already are,
and the manifest lists them under `derived_values`. The `srx-01` remote
system name and description are its own `lldpLocSysName` and
`lldpLocSysDesc`, which are already anonymised in the capture. A synthetic
"synthetic lab device" description would mislabel a real device. `srx-01.snmprec` is not modified, and the existing byte-identity test
still checks it. The manifest's `unanswered` note for 10.99.0.9 adds that
`lab-ph-01` advertises it. The README lists the new neighbours and what they
model.

Effect on the end-to-end run (seeds 10.99.0.13, 10.99.0.2 and 10.99.0.9,
depth 1): `lab-sw-01` now also advertises 10.99.0.13 and 10.99.0.9, but
both are seeds already recorded in the run, so the engine drops them and
the report does not change. With `lab-sw-01` as the only seed, 10.99.0.13
leads to `srx-01` at depth 1 and 10.99.0.9 is `no_response` at depth 1.
The tests use that run for the "reached through LLDP" scenario.

Alternatives: a neighbour in `srx-01` (discarded: the real capture is never
modified); a new unanswered address (discarded: 10.99.0.9 already exists
for that purpose, is documented, and is used by the IP-MAC entries); CDP in
`lab-sw-02` (discarded: it would model a FortiSwitch behaviour nobody
verified, see the Out of Scope section of the proposal).

### D10. Web section — Decision
`DevicePage` loads `/api/devices/{id}/neighbors` after the detail, in its
own effect, with its own error state. It shows a table of entries with:
- the local interface name, or the translated failure;
- the remote system name, description, chassis and port, with subtype
  names translated;
- capabilities as readable translated names, never hexadecimal (for
  example "switch", "router", "teléfono", "punto de acceso", "solo
  estación"; undefined bits as "bit N"). The raw value is available only on
  demand, with the provenance;
- management addresses and the match cell: a `Link` to the
  matched device with an "inferred" marker; or "ambiguous" with the
  candidate devices; or the candidacy reason and run.

The existing `Provenance` component shows each group's provenance and the
match evidence on demand. Stale and absent rows use the existing markers.
When the list is empty, the section shows the table states. Every string
uses new keys under `device.neighbors.*`, `neighbor_reason.*`,
`capability.*`, `lldp_subtype.*` and `query_outcome.*`, in both `es.json`
and `en.json`. The existing locale test enforces that both files have them.

### D11. Tests — Decision
- **Store and view, lab data** (`store_lab`/`discovery_run` helpers): the
  five `lab-sw-01` entries, the links of `srx-01` and `lab-sw-02` with their
  methods, `lab-ap-01` `out_of_scope`, `lab-ph-01` `no_response` (both
  runs of D9), `lab-cam-01` `no_management_address`, `srx-01` with an empty
  list and `lldpRemTable` `empty`.
- **Store fixtures:** conflict between methods; latest run wins; `unresolved`
  after an interrupted run; `auth_failed`; `not_recorded`;
  `management_addresses_unknown`; stale and absent entries; "match follows
  the inventory".
- **Scripted agent:** `noSuchObject` on `lldpRemTable`; no response on
  `cdpCacheTable` after an earlier run that stored CDP entries; a CDP cache
  with an IPv4 address, a row without address and an address of another
  type; `lldpRemManAddrTable` partial, `empty`, `no_response` and
  `not_available`.
- **Decoding:** unit tests for both bit layouts and undefined bits.
- **No query:** reading the neighbours records no query or run (the count of
  `snmp_queries` and `collection_runs` is unchanged). The discovery tests
  check that the set of MIB objects queried per device does not change.
- **API:** 200, 404 and 401. The route enumeration test picks the new route
  up by itself.
- **Frontend (Vitest):** the linked, unlinked, conflict, empty and error
  cases, in both languages.
- **Stack test:** reads the neighbours of `lab-sw-01` through the web port,
  using its own Compose project name and lab data. It never touches the
  developer's running stack.

### D12. Remote system description stored (migration 0007) — Decision
Added during implementation, after groups 1 to 4 had been approved. The
request asked to show the remote system's name and description. Discovery
walks every column of `lldpRemTable`, `lldpRemSysDesc` included, but
`neighbor_entries` had no column for it: only the remote *port*
description (`lldpRemPortDesc`) was stored. This was found while building
the web section. The author chose to add the column in this change rather
than defer it.
- Migration `0007` adds `remote_sys_desc` (1024 characters, like
  `remote_port_desc`) to the `entry` group. `remote_rows` maps
  `lldpRemSysDesc` to it, from the same query, so no query is added.
- Rows stored before the migration get a "never retrieved" carried entry
  for the new field. The group invariant would otherwise read the new
  `NULL` as a confirmed absence. The next `lldpRemTable` query of the
  device fills it.
- CDP has no system description column (`cdpCacheVersion` is the software
  version text, a different datum), so CDP entries leave it unknown.
- Data minimisation: the field is the neighbour's own `sysDescr`
  equivalent. `devices.sys_descr` is already stored for queried devices, so
  this adds no new kind of datum. It is shown only to the administrator.

Alternatives: leave it for a later change and show only the port
description (discarded by the author); reuse `remote_port_desc` (discarded:
a different datum, which the provenance would misdescribe).

## Data model and security impact

- **One migration, `0007` (D12):** `neighbor_entries.remote_sys_desc`. The
  CDP management addresses and the confirmed absence use the existing
  `man_addr` columns. The registry gains the two match methods and the two
  capability decodings.
- **No new index.** The lookups use `devices` by chassis,
  `device_addresses` by address and `run_devices` by target address, and
  those columns are not the leading column of an index. For the TFE sizes
  (tens to hundreds of devices) this is acceptable. Risk and mitigation are
  below.
- **Security.** The route is read-only and behind the administrator
  session. It sends no SNMP traffic, so RNF-02, RNF-03 and RNF-06 are not
  affected. The response contains inventory data: addresses, names and
  chassis identifiers. That data is sensitive and already returned by the
  detail. Nothing new is logged. Errors return the generic message of the
  inventory routes, never a value read from a device. No credential or
  secret is read or returned.

## Risks / Trade-offs

- [A match by address joins two devices when an address moves, for example
  after renumbering] → it is inferred, its evidence includes the last seen
  time of the address record, and a disagreement with the chassis method
  shows up as a conflict instead of a link.
- [A chassis identifier shared by several devices, such as a virtual
  chassis or a cloned virtual machine] → several matched devices are
  reported as a conflict, never as a link.
- [The candidacy record was created by another source, such as a seed] →
  `reached_via` and `found_from` are always returned and shown.
- [Slow reads without indexes on large inventories] → the time to read the
  neighbours of the largest device is measured in the OE6 evaluation. If it
  is too slow, a later migration adds indexes on
  `device_addresses(address)` and `run_devices(target_address)`.
- [Confirmed absence depends on the `lldpRemTable` and
  `lldpRemManAddrTable` queries of the same run agreeing on the entry keys
  (`local_port_num`, `remote_index`)] → both tables are walked within the
  same device collection, seconds apart. An entry that appears between
  the two walks has no `entry` confirmation in that run and is left
  unknown, never falsely marked as advertising no address.
- [Changing `lab-ap-01`'s capabilities alters a synthetic value that
  earlier changes used] → no test or spec depends on its capability value.
  The generator test and the manifest are updated with it.

## Open Questions

None open.
- Closed in review: `lab-ap-01`'s capabilities become `10`. That is
  wlanAccessPoint, bit 3 of `LldpSystemCapabilitiesMap`, counting bit 0 as
  the most significant bit of the first octet. The old value `04` (bit 5,
  telephone) did not match the device's role.

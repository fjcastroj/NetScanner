# Design

## Context

What the code does today (reviewed on `main` at `cd40e5a`):

- **Table registry** (`snmp/tables.py`). `BRIDGE-MIB::dot1dBase`, `dot1dBasePortTable` (`dot1dBasePort`, `dot1dBasePortIfIndex`), `dot1dTpFdbTable` (address, port, status), `Q-BRIDGE-MIB::dot1qTpFdbTable` (port, status; the filtering database id and the MAC address are the index) and `dot1qVlanCurrentTable` (`dot1qVlanFdbId` and three more columns) are declared and in the store's MIB object list. No code walks them.
- **Discovery** (`discovery/engine.py`). Per device, in order: system group, LLDP local data, addresses (`ipAddressTable`, fallback `ipAddrTable`), `ifTable`, `ifXTable`, ENTITY-MIB, LLDP ports, remote table and management addresses, CDP cache, and IP-MAC (`ipNetToPhysicalTable`, fallback `ipNetToMediaTable` when the first is `not_available` or `empty`). Each walk is recorded in `snmp_queries` with its outcome. A walk cut by the datagram budget stops the device's remaining tables. No forwarding table is read.
- **IP-MAC storage** (`store/observations.py`, `ip_mac_entries`). Key (device, `ifIndex`, IP address), MAC address, entry type (`other`, `dynamic`, `static`, `local`; `invalid` is skipped), interface through the observed cross-reference `ip-mac-ifindex`. One provenance group. No index on the MAC address or the IP address. The API does not expose these entries yet.
- **Provenance** (`store/groups.py`, `store/evidence.py`, `store/registry.py`). Every stored group has origin, method, evidence, first and last seen with their queries, and the latest complete query that confirmed it. Presence and staleness (`NETSCANNER_STALE_AFTER`, 7 days) are computed when reading; nothing is deleted because it is stale. Inferred data needs evidence with snapshots of the values used. Methods are registered with their origin and version. Evidence may cite records of a closed list of tables.
- **Neighbours and topology** (`neighbors/view.py`, `topology/build.py`). Both are computed when reading. A neighbour entry has a local interface (`local_map`), decoded capabilities, and a match with a managed device (`neighbor-chassis-id`, `neighbor-management-address`, `neighbor-chassis-address`, inferred). The topology builds links between interfaces, confirmed or one-sided, with the remote end's identity inferred. Both give what is needed to say that a port faces another network device; neither uses forwarding tables (RF-20 was left out of both changes).
- **Lab** (`lab/generate_synthetic.py`, never edited by hand). The hosts of the synthetic switches are taken from `srx-01`'s anonymised `ipNetToPhysicalTable`, so their MAC and IP addresses already match `srx-01`'s ARP data.
  - `lab-sw-01` (Q-BRIDGE-MIB): VLANs 10 and 20 with filtering databases 3 and 4 (`dot1qVlanFdbId`), 30 hosts learned on bridge ports 1 to 20, `srx-01`'s MAC address on the uplink, `lab-sw-02`'s MAC address on `ge-0/0/24`, its own MAC address with status `mgmt` on port 0, and two `self` entries. Bridge port *n* is `ifIndex` 500 + *n*.
  - `lab-sw-02` (BRIDGE-MIB only): `dot1dTpFdbTable` with `lab-sw-01`'s MAC address on port 1, one `self` entry and its five hosts on ports 2 to 6. Bridge port equals `ifIndex`. Its `ipNetToMediaTable` has the five hosts.
  - `lab-sw-03`: bridge port table but no forwarding table.
  - No synthetic device has `IF-MIB::ifStackTable`, and it is not in the table registry. Every bridge port points to a physical interface.
  - `srx-01`: bridge scalars only; its data is a pinned capture and is never changed.
- **Specs.** RF-12 is covered by `network-observations` and `device-discovery`. RF-13 to RF-17 and RF-22 have no requirement. RF-30 is generic (`data-provenance`). The snmp-lab spec already promises forwarding entries whose MAC addresses match `srx-01`, "so that later changes can locate hosts".

## Goals / Non-Goals

**Goals:**
- Read the forwarding tables in discovery under the same scope, credentials, budget and outcome rules as every other table.
- Store forwarding entries as observed data, with their translations as observed cross-references.
- Compute the end-host inventory, port roles and locations when reading, with inferred origin, method and evidence.
- Keep host data minimal, out of logs and URLs, and deleted after a configurable retention.
- Lab cases for every location rule.

**Non-Goals:**
- RF-16 (OUI vendor, DNS name), RF-18 (alerts), RF-20 (links from forwarding tables).
- Periodic forwarding-table collection outside discovery runs.
- Static forwarding entries, vendor MIBs.

## Decisions

### D1. Forwarding tables read in discovery runs — Decision

The tables are read at the end of each device's collection, after the IP-MAC tables:

1. `BRIDGE-MIB::dot1dBasePortTable`. If it is not `ok` or `partial`, the device is not treated as a bridge, and neither `ifStackTable` nor any forwarding table is read. The query is recorded as usual.
2. `IF-MIB::ifStackTable`, only its `ifStackStatus` column, to translate logical units to physical ports (D16).
3. `Q-BRIDGE-MIB::dot1qTpFdbTable`. If it is `not_available` or `empty`, `BRIDGE-MIB::dot1dTpFdbTable` is read instead. This is the same fallback rule as the address and IP-MAC tables.
4. When Q-BRIDGE-MIB gave rows, the `dot1qVlanFdbId` column of `Q-BRIDGE-MIB::dot1qVlanCurrentTable`. Only that column is requested: the port bitmaps are not needed.
   - The table is indexed by `dot1qVlanTimeMark` and the VLAN. `dot1qVlanTimeMark` is a TimeFilter (RFC 4363, RFC 2021): it filters the rows that changed since a value of `sysUpTime`, and is not the time a row changed. With TimeFilter 0 an agent returns every row, while the other values repeat rows already returned.
   - The walk therefore covers only TimeFilter 0: the index prefix 0 of the `dot1qVlanFdbId` column (`dot1qVlanFdbId.0`), not the whole column.
   - Implemented and tested in group 5, which also checks that the SNMP client can walk an index prefix and not only a whole column.
   - The row reader drops the time mark and dates nothing with it. The store treats a repeated identical association as one (D3).

Implementation decisions (group 5 review):
- **Bridge gate outcomes.** Only a bridge port table that is `empty` or `not_available` makes the device not a bridge (`not_bridge`). A bridge port table with no response gives the attempt `no_response`, and one with an error gives `error` with the bridge port query and its category: a silence or an error is not taken for a device that never had a forwarding table. Nothing is read after the gate in either case.
- **Empty Q-BRIDGE-MIB and BRIDGE-MIB not available.** The empty `dot1qTpFdbTable` is a complete answer. It stays the attempt's query, and the attempt is `complete`. When BRIDGE-MIB answers (`ok`, `partial` or `empty`), its walk replaces the Q-BRIDGE-MIB one.
- **Budget exhausted during a walk.** A forwarding or VLAN walk that runs out of datagrams ends as `partial` with `request_limit`, and the rows received are stored. When the VLAN walk is the one cut or not sent, the entries are still stored, the attempt is recorded, and only then does the device stop.
- **Lab limitation (snmpsim).** snmpsim answers `noSuchInstance` to a GET of any OID it does not hold, so in the lab a table that is not implemented is classified `empty`, not `not_available`: `lab-sw-02` gets `ifStackTable` and `dot1qTpFdbTable` `empty`, and `lab-sw-03` gets both forwarding tables `empty`, so its attempt is `complete`. An snmprec `noSuchObject` entry fixes the GET, but snmpsim then returns `noSuchObject` varbinds to GETNEXT and GETBULK, which RFC 3416 does not allow and which would break walks. The lab data and the SNMP client stay as they are; `not_available` is covered by scripted-agent tests. Real agents may behave the same way (HL9).

For each device it attempts, the run also records one `fdb_attempts` row, including when the walk was skipped by a run limit or the device did not answer (D17). Each walk is recorded in `snmp_queries` with its outcome. That keeps an empty table, a table that is not available and a device that did not answer distinct (RF-06). Being last, these walks are the first to be skipped when the datagram budget runs out, and that skip is recorded as for every table.

Alternatives:
- *A separate run kind for forwarding tables, on its own schedule.* Locations would be fresher, because forwarding entries age out in minutes (HL6). But it needs a scheduler, its own budget and its own records. **Discarded for this change** (review decision), and listed in the proposal as later work.
- *Read the forwarding tables on every device without the bridge-port gate.* This costs one or two probes per router or firewall for nothing. Discarded.
- *Fall back to `dot1dTpFdbTable` only when Q-BRIDGE-MIB is `not_available`.* Some agents implement Q-BRIDGE-MIB but leave it empty and fill BRIDGE-MIB (HL1). Discarded in favour of the existing fallback rule.

### D2. Row limit per forwarding table — Decision

`NETSCANNER_FDB_MAX_ROWS` (default 50 000, from 100 to 1 000 000, never above `NETSCANNER_SNMP_MAX_ROWS`) is passed to the walk of `dot1qTpFdbTable` and `dot1dTpFdbTable` as a per-walk row limit. The SNMP client takes the lower of the per-walk and the global limit.

A walk that reaches the limit:
- ends as `partial` with category `row_limit` (existing classification);
- adds `fdb_max_rows` to the run summary's `limits_reached`, and the device's address and the table to a new summary list, `fdb_row_limits`;
- stores the rows received;
- confirms no absence, as for every partial walk.

That attempt is not complete. The device's sightings are therefore unconfirmed (D17): they are not used to classify a location, and the location carries the flag `unconfirmed_devices`. The sighting that would make it direct may be among the rows not read.

The global datagram budget still applies to these walks.

Implementation decisions (group 5 review):
- **Whole rows on a row-limit cut.** The forwarding tables are walked column by column, with only the columns the store uses (port and status). When the limit cuts the first column, the client keeps that column's first rows and completes the other columns for those rows only, stopping past the last kept index. A stored row therefore has every column, never a port without its status.
- **Budget during that completion.** The completion counts against the global datagram budget like any request. If the budget ends midway, the walk is `partial` with `request_limit` and confirms no absence.
- **Rows cut by a silence.** A row left without its port or status by a walk that stopped (a silence, the budget) is counted in the query's `skipped`, not in `rejected`: it was not received, it was not invalid.
- **Not a stopping limit.** `fdb_max_rows`, like `max_candidates`, does not stop later candidates: the next devices are queried as if it had not been reached, and the other limits treat them as usual.
- **Effective value.** The run summary records the effective `NETSCANNER_FDB_MAX_ROWS` as `fdb_max_rows`. `DiscoveryCeilings`, which the API returns, is unchanged.

Alternatives:
- *Global row limit only (200 000).* It does not let the administrator bound the largest tables apart. Discarded.
- *Store nothing when the limit is reached.* That hides every host of a large switch. Discarded: storing with a flag is more useful and remains honest.

### D3. Forwarding entries as observed data — Decision

A new table, `fdb_entries`, holds one row per (device, filtering database, MAC address, bridge port).
- The filtering database is NULL for BRIDGE-MIB entries.
- The unique key `(device_id, fdb_id, mac_address, bridge_port)` uses `NULLS NOT DISTINCT` (PostgreSQL 15 or later; the project uses 17).
- The bridge port is part of the key, so a MAC address that moves to another port of the same switch gets a new row, and the old row keeps its own first and last seen (D8).
  - One walk gives at most one port per filtering database and MAC address, because the table index has no port.
  - Presence follows the store's rule: a row is present when the latest complete query of its table on its device confirmed it. The old port's row is therefore no longer present after the next complete walk, and stays only in the history.

The row has four provenance groups, following the pattern of `neighbor_entries` and its `local_map` group:

| Group | Fields | Origin and method | Sources |
|---|---|---|---|
| `entry` | the row itself (its key holds the bridge port) | observed, no method | the forwarding table query |
| `port_map` | `if_index`, `interface_id`, `port_failure` | observed, `fdb-bridge-port-ifindex` | the forwarding table query, the `dot1dBasePortTable` query, the interface record |
| `vlan_map` | `vlan_id`, `vlan_failure` | observed, `fdb-id-vlan` | the forwarding table query, the `dot1qVlanCurrentTable` query |
| `stack_map` | `port_if_index`, `port_interface_id`, `stack_failure` | observed, `fdb-ifstack-lower-layer` | the `ifStackTable` query, the interface records of each step (D16) |

These translations are MIB cross-references, not guesses. That is why they are observed, like `ip-mac-ifindex`.

When a translation cannot be made, the value is NULL and the failure says why:
- `port_failure`: `bridge_port_zero`, `bridge_port_not_mapped`, `interface_unknown`;
- `vlan_failure`: `bridge_mib` (BRIDGE-MIB has no VLAN), `fdb_id_not_mapped`, `fdb_id_shared` (several VLANs share one filtering database: shared VLAN learning), `vlan_table_unavailable`.

Statuses:
- Only `learned` (3) is stored. `other` (1), `invalid` (2), `self` (4) and `mgmt` (5) are discarded.
- The count of discarded entries per status goes to the query's store result. No discarded value is stored.
- Multicast MAC addresses (group bit set) are rejected as invalid values.

**Implementation decisions (group 4).** A translation is given only when the correspondence is unambiguous:
- **Port.** Each bridge port has one row in `dot1dBasePortTable` and each `ifIndex` one interface, so a port found there is unambiguous. A bridge port without a row, or whose `dot1dBasePortIfIndex` is missing or 0, is `bridge_port_not_mapped`. An `ifIndex` that is not an interface of the device is `interface_unknown`: `if_index` keeps the value read, `interface_id` is NULL, and the sources are the forwarding table query and the bridge port query, with no interface record.
- **VLAN.** The VLAN is given only when exactly one VLAN of a complete table maps to the filtering database.
  - Two or more VLANs on the same filtering database is `fdb_id_shared`, even in an incomplete table, because the sharing is already seen.
  - The table is incomplete when the walk is `partial`, when it has rejected rows, or when a VLAN has no `dot1qVlanFdbId`. An incomplete table could hide another VLAN of the same filtering database, or the only one. It therefore gives `vlan_table_unavailable`, never a VLAN and never `fdb_id_not_mapped`.
  - The same VLAN returned again with the same filtering database (under another `dot1qVlanTimeMark`, a TimeFilter, D1) is one association and raises no ambiguity. The same VLAN with different filtering databases contradicts itself: the table is treated as incomplete, `vlan_table_unavailable`, for every entry of the walk.
- **Provenance of a failed translation.** The method and its sources are cited whenever the source table was read (`ok`, `empty` or `partial`), a failed translation included, and the same holds in `port_map`, `vlan_map` and `stack_map`.
  - `port_map` always cites them, because the bridge port table is always read (it is the bridge gate, D1).
  - `vlan_map` cites nothing for `bridge_mib`, or when the VLAN table was not read or did not answer with rows.
  - `stack_map` cites nothing when `ifStackTable` is unavailable.
  - A valid translation is told apart from a failed attempt by its failure column: it is valid exactly when `port_failure`, `vlan_failure` or `stack_failure` is NULL.
- **Invalid rows of companion tables.** The bridge port and VLAN tables are not stored. Their invalid rows are counted per MIB object in the store result of the forwarding walk (`aux_rejected`), without any identifier or value. The `row_count` and `rejected_count` of their own queries keep their existing meaning and are not changed. Invalid `ifStackTable` rows are counted in that query's `rejected_count` when the aggregate members are stored.

Alternatives:
- *Translate when reading instead of storing `if_index` and `vlan_id`.* The bridge port table and the VLAN table would have to be stored as well. More tables, and no gain. Discarded.
- *Store `self` entries flagged.* They are the switch's own addresses, already known. Discarded (RF-13 says discard).

### D16. Logical units translated to physical ports through `ifStackTable` — Decision (review decision; hypothesis HL2)

On Juniper, `dot1dBasePortIfIndex` may give the `ifIndex` of a logical unit (`ge-0/0/23.0`). LLDP local ports and the topology use the physical port (`ge-0/0/23`). Without a translation the role signals of D6 would never meet, and every host would sit on a port without a neighbour.

`IF-MIB::ifStackTable` (index `ifStackHigherLayer.ifStackLowerLayer`) is read on bridges only, right after `dot1dBasePortTable`. When a forwarding entry is stored, its interface (`port_map`) is translated to the port used for roles and locations (`stack_map`).

Which rows count:
- Only rows with `ifStackStatus` = `active` (1). Rows that are `notInService`, `notReady`, or that have any other or invalid status, are ignored, so they never add a relation.
- Rows with higher layer 0 are ignored: they only say that an interface is at the top.
- A row with lower layer 0 only ends the walk at that interface: it is at the bottom. It is never followed.

The translation follows the active lower layer step by step:
- It stops at an interface with no active lower layer: a physical port, or one whose only active row has lower layer 0.
- An interface with several active lower layers is an ambiguous branch, and the walk stops there:
  - when that interface's `ifType` is `ieee8023adLag` (161), it is a link aggregate and the port is the aggregate, with no failure;
  - otherwise the port is that interface, with failure `stack_branch_ambiguous`.
- It is observed, method `fdb-ifstack-lower-layer`: a MIB cross-reference, with sources the `ifStackTable` query and the interface record of each step.
- An interface without active stack rows is its own port, with no failure.
- **Partial walk (implementation decision, group 4).** A walk returns `ifStackTable` in index order, higher layer first, up to where it stopped. The rows of an interface therefore count as complete only when the walk went on to an interface with a higher number.
  - Reaching an interface whose rows may have been cut gives `stack_incomplete`, with the bridge-port interface as the port. A lower layer lost to the cut could turn a single relation into an aggregate or a branch. For example, a walk cut after `560.525` would otherwise translate `ae0` to its member.
  - The row "partial and no active row for that interface" of the table below is a case of this rule.
  - Any invalid `ifStackTable` row may hide a relation, so nothing is taken as known and the translation gives `stack_incomplete`.

The cases are:

| Situation | `port_if_index` | `stack_failure` |
|---|---|---|
| `ifStackTable` `ok` or `empty`, translation done (or no layering) | the port reached | none |
| several active lower layers, `ifType` `ieee8023adLag` | the aggregate | none |
| several active lower layers, any other `ifType` | the interface where the branch starts | `stack_branch_ambiguous` |
| `ifStackTable` `not_available`, no answer, error or not read | the bridge-port interface | `stack_table_unavailable` |
| `ifStackTable` `partial` and no active row for that interface | the bridge-port interface | `stack_incomplete` |
| a lower layer that is not an interface of the device | the last known interface | `lower_layer_unknown` |
| a loop in the active rows | the bridge-port interface | `stack_loop` |
| no interface to start from (`port_failure`) | none | none: the role is `unknown` (D6) |

A location whose sighting has a `stack_failure` carries the flag `stack_unverified`: the port may be a logical unit, so its role may be wrong. A recognised aggregate (`ieee8023adLag`) carries no `stack_failure`.

**What is stored from `ifStackTable`** (third review). The translation of each forwarding entry is stored on the entry (`stack_map`). The aggregate-member relation is also stored, as observed data of the device, in a new table `aggregate_members`:
- One row per active stack row whose higher layer is an interface of `ifType` `ieee8023adLag` and whose lower layer is not 0: device, aggregate interface, member `ifIndex`, and member interface when it is known.
- It has one provenance group, observed, no method, whose source is the `ifStackTable` query.
- Presence follows the store's rule: a member that the latest complete `ifStackTable` walk no longer has is not present.
- Other stack rows (logical units over ports) are not stored. They only serve the translation at storage time, like the bridge port table.

**How the relation reaches the role.** The inventory's read transaction (D5) loads:
- for every aggregate port involved, its present `aggregate_members` rows;
- the latest `ifStackTable` query of each device.

The role of an aggregate port is then computed on the aggregate and on each present member (D6).

Alternatives:
- *Leave HL2 as a follow-up.* **Discarded** in review: on Juniper it would make every location probable or wrong.
- *Translate by name (strip `.0` from `ifName`).* Vendor-specific and unverifiable. Discarded.
- *Treat `ifStackTable` `not_available` as "no layering" without a flag.* It hides that the port was not checked. Discarded.
- *Treat every interface with several lower layers as an aggregate.* A row that is not a link aggregate (for example a VLAN interface over several ports) would be presented as one. Discarded: only `ieee8023adLag` is described as an aggregate.
- *Follow rows of any status.* A `notInService` relation is not in effect. Discarded.

### D4. Correlation with IP-MAC entries (RF-12) — Decision

The existing IP-MAC entries are reused without change in collection:
- They are joined with forwarding entries by MAC address.
- Entries of type `local` (the device's own addresses) are not host addresses.
- Two indexes are added: `ip_mac_entries (mac_address)` and `ip_mac_entries (ip_address)`.
- The IP of a host is shown with the IP-MAC entry's own provenance: observed, source device and table. The join by an equal MAC address adds no inference.

Review result: the stored IP-MAC entries are enough to correlate. Their limits are recorded as hypothesis HL4. They exist only on the layer 3 gateway of each VLAN. A host whose gateway is not a managed device has no IP address. ARP and neighbour entries age out (HL6).

### D5. End-host inventory computed when reading — Decision

A host is a MAC address that meets all of the following:
- it appears in a stored learned forwarding entry, or in an IP-MAC entry of type `dynamic`, `static` or `other`;
- it is unicast;
- it is not a known MAC address of a managed device. Known MAC addresses are the interface physical addresses and the chassis identifiers of subtype MAC address.

Nothing is stored for the host itself. Its addresses, VLANs, first and last observation, location and history are computed from the forwarding and IP-MAC entries in one read-only transaction, as the neighbour view and the topology are. A MAC address that appears only in IP-MAC entries is a host whose location is `not_located`.

Implementation decisions (group 6):
- **Presence of a forwarding entry.** It follows D17, not the latest complete query of the table: an entry is present when the device's latest `complete` attempt confirmed it (its `entry_last_complete_query_id` is that attempt's query). A complete walk that is not an attempt's query, such as one followed by an isolated exception, therefore neither confirms nor removes anything: the entries stay sightings of the earlier complete attempt, unconfirmed by the `error`. When the forwarding table changes between runs (Q-BRIDGE-MIB in one run, BRIDGE-MIB in the next, or the reverse), the entries of the other table are not confirmed by the latest complete attempt, so they are history only and give no sighting.
- **Code.** `netscanner/hosts/` holds the pure functions `port_role` (D6) and `locate` (D7), and the read-only transaction `read_hosts` (by MAC addresses, by IP address or by device). It sits outside `netscanner.store` because it uses the neighbour view, as the topology does.
- **`read_port_roles`.** It gives the role of every port of one device that has a present learned entry, including entries of managed MAC addresses, which are not hosts. The device page (task 9.2) and the device's host route (D11) use it, so a port facing only another managed device still has its role.

Alternatives:
- *A stored `end_hosts` table updated at the end of each run.* It gives a stable id per host, but it duplicates data, adds a write path and grows the data kept about people. **Discarded.** The cost is that hosts have no id, which is why D10 uses the MAC address in request bodies.
- *Leave ARP-only hosts out of the inventory.* A search by IP would then answer "unknown" for hosts the network knows. Discarded.

### D6. Port role — Decision (Inferred)

The role of a port is computed when reading, with method `host-port-role`, inferred, and evidence listing the signals found. The port is the one reached through `ifStackTable` (`port_interface_id`, D16), never the logical unit. A port is `infrastructure` when at least one of these holds:

| Signal | Condition |
|---|---|
| `neighbour_managed` | A present LLDP or CDP entry on the port matches a managed device. |
| `neighbour_capability` | A present LLDP or CDP entry on the port advertises router, bridge, WLAN access point or repeater. Telephones are an exception: telephone together with bridge (a phone with a PC port) does not count. |
| `reported_by_managed` | A managed device reports this device as its neighbour with a port that maps to this interface. This is the far end of a one-sided or confirmed topology link. |
| `managed_mac` | A present learned forwarding entry on the port holds a known MAC address of another managed device. |

**Aggregates** (third review). When the port is an aggregate (`ifType` `ieee8023adLag`), the signals are evaluated on the aggregate and on each of its present members (`aggregate_members`, D16). LLDP and CDP run per physical link, so a neighbour is usually reported on a member, not on the aggregate (HL8). The rules:
- The role is `infrastructure` if the aggregate or any known member has a signal. The evidence names the member where each signal was found.
- With no signal anywhere, the role is `unknown`, not `access`, in either of these cases:
  - the device's latest `ifStackTable` walk was not complete (`partial`, no answer, error, not available);
  - no present member row lets the members be established.

  The reason in the evidence is `aggregate_members_unknown`.
- With no signal and the members established by a complete walk, the role is `access`.

The rule depends on no vendor. Which interface a vendor reports LLDP on is hypothesis HL8.

It is `unknown` when the forwarding entry has no interface (`port_failure`), or in the aggregate case above. Otherwise it is `access`.

Implementation decisions (group 6):
- **`reported_by_managed`.** A present LLDP or CDP entry of another managed device, linked to this device, names a port. That port is matched to an interface of this device in two ways:
  - for CDP, and for LLDP port ids of subtype `interfaceAlias`, `interfaceName` or `local`, it is compared with the interface names (`ifName`, `ifDescr`);
  - an LLDP port id is also compared with this device's own LLDP local port ids.

  The signal counts only when exactly one interface matches. In the lab, `lab-sw-01` reports `lab-sw-02` on its port 1, so that port has `reported_by_managed` as well as `managed_mac`.
- **Evidence limits.** The role is computed from every signal. The evidence lists, after the port record and its snapshot, the first signal of each kind found, so every kind always appears; then the rest of the signals by kind, member and record; then the aggregate members. It stops at the store's limits: 64 inputs and 16 KiB counted on the serialized document. It then carries `truncated` and `omitted`, the number of inputs left out per group.
- **Known limitation.** Clients behind an unmanaged access point are located `probable` with `only_infrastructure_ports`. The access point's port is `infrastructure` by `neighbour_capability` (WLAN access point), as in the lab's `ge-0/0/19` case. Telling wireless clients behind an access point apart from hosts behind a switch is a possible later improvement and is not part of this change.

`managed_mac` uses forwarding entries only to say that a network device is behind the port. It does not say which one or create a link. That stays for RF-20.

Alternatives:
- *Treat WLAN access point ports as access ports.* Wireless clients would show as directly connected to the access point's switch port, which is not where they are. **Discarded.** They are probable, behind the access point.
- *Treat ports with many MAC addresses and no neighbour as infrastructure* (an unmanaged switch under a desk). There is no sound threshold without real data. **Discarded** in review: the device detail shows the number of hosts per port, and the case is a documented known limitation.
- *Use the LLDP capabilities only.* `lab-sw-02` has no LLDP-MIB, so its port towards `lab-sw-01` would look like an access port. Discarded.

### D7. Location rules — Decision (Inferred)

A location is classified only from confirmed sightings (D17): learned forwarding entries confirmed by the latest forwarding-table attempt of their device, when that attempt was complete.

| Confirmed sightings | Kind | Method | Reason |
|---|---|---|---|
| exactly one access port (one device and interface, whatever the VLANs) and no `unknown` port | `direct` | `host-location-access-port` | `single_access_port` |
| two or more access ports | `probable` | `host-location-candidates` | `multiple_access_ports` |
| no access port, at least one infrastructure port | `probable` | `host-location-candidates` | `only_infrastructure_ports` |
| some port `unknown` and no single access port | `probable` | `host-location-candidates` | `port_unknown` |
| would be `direct`, but an unconfirmed sighting sits on an `access` or `unknown` port (D17) | `probable` | `host-location-candidates` | `unconfirmed_alternative` |
| none, but unconfirmed sightings exist | `not_located` | none | `no_confirmed_sighting` |
| none at all | `not_located` | none | `no_current_sighting` |

Rules for each location:
- A direct location also lists the infrastructure sightings as part of its evidence (the path).
- A probable location lists every candidate port.
- Unconfirmed sightings are returned beside the location, each with its device, port role and reason (D17). They never make a location direct or probable on their own. An unconfirmed sighting on an `access` or `unknown` port is the one exception: it stops a location from being direct (D17), and it is then listed as an unconfirmed candidate, apart from the confirmed ones.
- Flags:
  - `unconfirmed_devices`: a coverage warning naming every device that has had at least one complete forwarding-table attempt and whose latest attempt is unconfirmed (D17), whether or not it had seen this host;
  - `mixed_runs`: the confirmed sightings used come from attempts of different runs (the location can still be direct);
  - `stack_unverified` (D16);
  - `stale`, when the newest confirmed sighting used is older than `NETSCANNER_STALE_AFTER`.
- Ports are compared after the `ifStackTable` translation: two logical units of one physical port are one port.
- The evidence holds one input per sighting. Each input cites the `fdb_entries` record and holds a snapshot of the device, the bridge-port interface name and the port name after translation, VLAN, bridge port, stack failure if any, last seen time and port role with its signals. The location can therefore still be explained after the entries change.

Implementation decisions (group 6):
- **Evidence limits.** The classification always uses every sighting. With 40 candidate access ports, the location considers all 40, even when the evidence lists fewer. The evidence lists the sightings in a fixed order that puts what decides first:
  1. confirmed sightings on `access` or `unknown` ports;
  2. unconfirmed alternatives (`access` or `unknown`);
  3. confirmed infrastructure sightings (the path);
  4. the other unconfirmed sightings.

  Within each group the order is deterministic: device, port, bridge port, VLAN, entry. The evidence stops at 64 inputs or at 16 KiB counted on the serialized document, whichever comes first. It then carries `truncated` and `omitted`, the number of sightings left out per group. The candidates of a location are never truncated.
- **Already probable.** A location whose confirmed sightings are only on infrastructure ports would not be direct without the unconfirmed one. It keeps `only_infrastructure_ports` and lists the unconfirmed access port apart, as the second lab run without `lab-sw-02` shows. Only a location that would otherwise be direct gets `unconfirmed_alternative`.
- **Known limitation.** Clients behind an unmanaged access point stay `probable` with `only_infrastructure_ports` (D6). This is a possible later improvement, not part of this change.

Alternatives:
- *Pick the "deepest" infrastructure port for a probable location.* It needs the forwarding-table topology of RF-20. Discarded for now.
- *Prefer the port with the newest sighting when there are several access ports.* It hides a real ambiguity, such as a moved host or a virtual machine host. Discarded: the location lists them all.

### D17. Time coherence: confirmed and unconfirmed sightings — Decision (review decision)

Forwarding tables of different switches are read at different times, and some readings fail. So that a location never mixes a fresh table with a table that stopped answering, the cut is made per device.

**Forwarding-table attempts.** Each discovery run records, for each device it attempts, one row in a new table `fdb_attempts`: run, device, status, the forwarding table query if one was sent, and a detail.

| Status | When |
|---|---|
| `complete` | the forwarding table walk ended as `ok` or `empty` |
| `partial` | it ended as `partial` (row limit, datagram limit, or an answer stopped) |
| `no_response` | the forwarding table walk had no response, or the device did not answer the run at all. The device is identified by a stored address of exactly one device. |
| `skipped` | the walk was not sent because a run limit was reached (datagram budget or device limit); the detail names the limit |
| `error` | the walk ended as `error` |
| `not_available` | both forwarding tables are `not_available` |
| `not_bridge` | `dot1dBasePortTable` was not `ok` or `partial` |

**Classification of each sighting.** A sighting is a learned forwarding entry that is present under the store's rule.
- **Confirmed:** the device's latest attempt is `complete`, and that attempt's query confirmed the entry. Only confirmed sightings classify a location.
- **Unconfirmed:** after the device's latest complete attempt, a later attempt ended as `no_response`, `skipped`, `partial`, `error`, `not_available` or `not_bridge`. The sighting is shown with that attempt's status as its reason and is not used to classify. The location carries `unconfirmed_devices`. This holds even when the entry is not stale and a partial walk refreshed it.
- An entry that the latest complete attempt did not confirm is not present. It is history only (D8).

**Unconfirmed alternatives** (third review). Take a device B whose latest complete attempt contained the host's MAC address, and whose later attempt is unconfirmed: `no_response`, `skipped`, `partial` or `error`, and, for the same reason, `not_available` or `not_bridge`. That earlier sighting's port role is computed as for any sighting (D6), and then:

| B's earlier sighting | Effect on the location |
|---|---|
| on an `access` or `unknown` port | A relevant alternative: the host may now be there. The location cannot be `direct`. What would have been direct becomes `probable` with reason `unconfirmed_alternative`, and the unconfirmed candidate is listed with its reason. A location that is already `probable` keeps its reason and also lists that candidate, marked unconfirmed. |
| on an `infrastructure` port | Coherent with the path: the location keeps its classification and only carries `unconfirmed_devices`. |
| none: B had not seen this MAC address | A coverage warning only: `unconfirmed_devices`. |

Without confirmed sightings, the location stays `not_located` with `no_confirmed_sighting`, and every unconfirmed sighting is listed.

**Devices that never had a forwarding table** (final review). `unconfirmed_devices` and `unconfirmed_alternative` consider only devices with at least one `complete` attempt in `fdb_attempts`. A device whose attempts have always been `not_available` or `not_bridge` (a switch without forwarding tables, a router), or that never completed a forwarding-table walk, raises no warning: it has nothing to confirm or contradict. In the lab, `lab-sw-03`'s attempts are `complete` without rows (D1, lab limitation): its latest attempt is complete, so it raises no warning either.

**Mixed runs.** When the confirmed sightings used come from attempts of different runs, the location carries `mixed_runs`. It is informative only: a direct location stays direct.

The row limit of D2 is a `partial` attempt, so it is covered by this rule. The earlier flag `fdb_incomplete` is replaced by `unconfirmed_devices`.

Implementation decisions (group 5 review):
- **Error without a query.** An exception isolated to one device (D3 of the discovery design) before or during the forwarding tables records `error` without a query, with the fixed detail `exception`. The exception's message and type are never stored there: they may carry values read from the device. A check requires a detail on every `error` without a query, as for `skipped`. The detail of an attempt is a closed list: the limit names (`max_datagrams`, `max_devices`), `exception`, or a query error category.
- **Bridge gate.** `not_bridge` only for a bridge port table `empty` or `not_available`; `no_response` and `error` otherwise, with the bridge port query (D1).
- **Several addresses of one device in a run.** The attempt is recorded once per run and device. A later attempt replaces the recorded one only when it ranks higher: `complete` > `partial` > `error` > `not_available` > `not_bridge` > `no_response` > `skipped`. Equal ranks keep the first. So the recorded attempt is the best read, and its query is the one whose observations were stored last for the entries it confirmed.
- **No second read.** The engine does not read the forwarding tables of a device again in the run once a read was `complete`, nor while another address of the device is reading them. After a read that was not complete, another address may read them again, and a better result replaces the attempt.

Implementation decisions (group 6):
- **Presence from the latest complete attempt** (D5). An entry is present only when the device's latest `complete` attempt confirmed it. It is confirmed when that attempt is also the latest attempt, and unconfirmed otherwise, with the latest attempt's status and detail as its reason. A device that never had a `complete` attempt gives no sighting and never appears in `unconfirmed_devices`.
- **`mixed_runs`.** It comes from the run of each confirming attempt. A switch skipped by the budget records `skipped` and becomes unconfirmed, so it never gives `mixed_runs`. Only a switch not attempted at all in the later run, for example excluded, keeps its earlier complete attempt and mixes runs.

`fdb_attempts` holds no host data: run, device, status, query and limit name only. It is kept with the runs and is not subject to the host retention.

Alternatives:
- *Use every present entry, whatever happened later* (the first draft). A switch that stopped answering would keep "confirming" hosts that may have moved. Discarded in review.
- *A global cut: only the latest run.* A run that skips one switch by budget would hide every host behind it. Discarded: the cut is per device.
- *Derive attempts from `snmp_queries` and the run summary.* A skip by budget sends no query, so it leaves no query record, and a device that did not answer has no forwarding query either. Discarded: an explicit record is simpler to test.

### D8. History (RF-17, basic) — Decision

A host's history is all its forwarding entries and IP-MAC entries, present or not, each with first and last seen, device, port, VLAN or address, and whether it is present.

The bridge port is in the forwarding entry's key (D3). A host that moves from one port to another of the same switch therefore shows two rows: the old port no longer present, and the new one present and used by the location.

Remaining limitation: a host that leaves a port and later comes back to the same port shows one period, from the first to the last observation. A sighting per run would remove it but multiplies the stored personal data. **Decision:** keep the limitation and document it.

### D9. Staleness and retention of host data (RF-30) — Decision

- **Staleness.** It is unchanged and computed when reading. A stale datum is shown with its mark and is not deleted.
- **Retention.** `NETSCANNER_HOST_RETENTION` (ISO 8601 duration, default P30D, configurable to a value strictly greater than `NETSCANNER_STALE_AFTER`, up to P365D, period to be confirmed with the organisation) deletes end-host data whose last seen time is older than the retention. Its exact scope:
  - `fdb_entries` rows whose MAC address is not a known MAC address of a managed device;
  - `ip_mac_entries` rows of type `dynamic`, `static` or `other` whose MAC address is not a known MAC address of a managed device;
  - in evaluation snapshots of runs started before the limit, only the end-host data (see below).

  It never deletes:
  - `ip_mac_entries` of type `local` (the devices' own addresses);
  - entries holding a managed device's MAC address;
  - devices, interfaces, addresses, neighbour entries, runs, queries or `fdb_attempts`.

  The collector runs it once an hour, in batches, like polling retention, in a loop of its own beside polling, so it runs whether or not any interface is monitored. Every discovery run also applies it once before reading anything (group 7 review), with the same code and the same log line, which holds only counts. Deletion depends on time since the last observation, not on staleness, so the data-provenance rule "nothing is deleted because it is stale" still holds.
- **Age of an entry** (group 7 review). An entry is aged by its last seen time (`entry_last_seen_at`, `last_seen_at`), never by its first: an entry first seen long ago and seen again within the retention is kept. Deletion depends only on that time, not on the forwarding attempts: a partial walk that reads an entry also updates its last seen time, so an entry is not deleted because no `complete` attempt confirmed it.
- **End of a location** (group 7 review). When a sighting passes the retention without being seen again, it is deleted. If it was the host's last evidence of location, the host has no known location any more: locations are computed when reading (D10), so nothing else has to be removed, and no stored row points at a forwarding or IP-MAC entry, so the delete leaves no broken reference.
- **Snapshots** (review decision). Evaluation snapshots follow the same retention, for data minimisation, and keep everything that is not end-host data. This applies to every schema version: a version 1 snapshot holds the same end-host IP-MAC entries as a version 2 one, so it is purged too (final review). A version 2 snapshot holds only end-host data its run observed (D13, group 7 review), so none of it precedes the run's start. When a snapshot's run started earlier than the limit, the same job rewrites its content:
  - it removes every device's `fdb` (version 2);
  - it removes the top-level `host_locations` (version 2);
  - from every device's `ip_mac`, it removes the entries of end hosts (types `dynamic`, `static`, `other` with a MAC address that is not a managed device's);
  - from `unanswered`, it removes the candidates taken from IP-MAC entries (`reached_via` `ip-mac`): their addresses are end hosts' (group 7 review);
  - it records `host_data_removed_at`, also in a version 1 snapshot, whose schema version does not change.
- **Date of a snapshot** (group 7 review). A snapshot is dated by its run's `started_at`. A run without it (`pending`, or interrupted before it started) is dated by its `finished_at`, and one without either by the snapshot's own `created_at`, which is never empty. The lifecycle constraint of `collection_runs` gives every started run its `started_at` and every closed run its `finished_at`, and the store writes a snapshot in the same transaction that closes its run, so only a direct write can leave a snapshot beside an open run; it is still purged. A run really in progress started within the limit, so the job never touches its snapshot. Version 1 snapshots, which may hold IP-MAC entries seen before their run, are dated the same way; they come only from `main`, where this change is not merged, and no data migration is made.
- **Longest real retention** (group 7 review). The principle: no end-host MAC or IP address is kept longer than `NETSCANNER_HOST_RETENTION` (R) after it was last seen. With the job running, an entry last seen at L is deleted from its table by L + R + 1 hour, and a version 2 snapshot holding it was taken by a run that started at or before L, so it is purged by L + R + 1 hour as well: **R + 1 hour at most** (one job period, plus the time a batch takes). Before this review a snapshot copied history and earlier runs' sightings and was dated by its run's end, which gave 2R + 2 hours. The bound depends on the job running: the filter at creation keeps a snapshot from copying expired data, but nothing deletes expired data while no retention runs. With the collector stopped, the next discovery run deletes it before reading anything; with neither running, expired data stays in the tables until one of them runs.

  A snapshot without any end-host data is left unchanged and gets no `host_data_removed_at`.

  Devices, interfaces, neighbours, `local` IP-MAC entries and the run figures stay in the snapshot. The README documents this: location accuracy must be measured within the retention, or with a longer retention set for the evaluation period.
- **Personal data and its retention** (group 7 review). Not every personal datum follows `NETSCANNER_HOST_RETENTION`. The full map:

  | Data | Where | Retention |
  |---|---|---|
  | End-host MAC and IP addresses, their ports and VLANs | `fdb_entries`, `ip_mac_entries` (not `local`, not managed MAC addresses) | `NETSCANNER_HOST_RETENTION` from the last sighting |
  | The same, copied, and host locations with their evidence | evaluation snapshots (`fdb`, `ip_mac`, `host_locations`, IP-MAC candidates in `unanswered`) | `NETSCANNER_HOST_RETENTION` from the run's start |
  | Locations, roles and their evidence | computed when reading (D10) | not stored |
  | End-host IP addresses of traffic (`sender`, `receiver`) | `traffic_top_aggregates` | `NETSCANNER_SFLOW_RETENTION` (default 7 days, add-sflow-analysis) |
  | Address of the administrator's client | `login_attempts` | one day (add-admin-authentication) |
  | Address of the administrator's client | `sessions` | until the session expires or is closed |
  | End-host addresses that were discovery candidates (known limitation) | `run_devices.target_address`, `snmp_queries.target_address` | with the run history, no limit |
  | End hosts that speak LLDP or CDP (known limitation) | `neighbor_entries` | with the inventory, no limit |

- **Known limitations, later improvements** (group 7 review). They are not part of this change:
  - With `follow_ip_mac` enabled, discovery tries the addresses of IP-MAC entries; an end host that does not answer keeps its address in `run_devices.target_address` and `snmp_queries.target_address`, with the run history, without limit. `follow_ip_mac` is disabled by default and must stay disabled during the evaluation. The retention only removes these candidates from snapshots.
  - Neighbours reported by LLDP or CDP that are end hosts (an IP phone, a computer running an LLDP agent) keep their chassis MAC address, management addresses and name in `neighbor_entries`, like the rest of the inventory.

Alternatives:
- *Keep host data forever, like the rest of the inventory.* MAC and IP addresses of end hosts can identify people, so keeping them without limit fails data minimisation. Discarded.
- *Apply the retention only to forwarding entries.* IP-MAC entries hold the same kind of data. **Decision:** apply it to both.

### D10. Personal data out of logs and URLs — Decision

- **Stored data.** For an end host the system stores its identifying attributes:
  - the MAC address;
  - the IP addresses;
  - the VLAN, filtering database, bridge port, interface and port where it was seen.

  With them it stores their provenance: source device, MIB table, queries, first and last seen, and presence. It also keeps the evidence of the inferences, which are snapshots of those same values and of the port signals, and the failure reasons of the translations. Nothing else is kept about a host: no name, no vendor, no traffic. Locations, roles and the inventory are computed when reading and not stored, except inside evaluation snapshots, within the retention (D9).
- **Logs.** No log line contains a host MAC or IP address:
  - the run summary and the device errors keep their current rule: class names only, and no row values;
  - a validation error names the field, never the value.
- **URLs.** Searches and host details are `POST` requests with the query or the MAC address in the body. nginx and uvicorn access logs record the request line, so with `POST` they never record an identifier. The device hosts endpoint uses the device id.
  - The web page keeps the search in component state, not in the URL, so it does not stay in the browser history either.
- **Browser** (group 9 review). These are additional measures, not guarantees: the browser, extensions or the operating system may still keep what is typed or shown.
  - Text that is neither an IP nor a MAC address is refused in the page, with the accepted formats, and is never sent.
  - The search box has `autocomplete="off"`, `spellcheck="false"`, `autocapitalize="off"` and `autocorrect="off"`, so the browser does not offer earlier searches or send the text to a spelling service.
  - Neither the query nor the host detail is written to `localStorage`, `sessionStorage`, `history.state` or the URL. Only the language choice is in `localStorage`. A component test, and Playwright on the lab stack, search, open a detail, leave the page and come back, and find no trace of the address or the MAC address in any of them.
- **Validation errors.** A 422 answer names the field and the error code without the submitted value. The default FastAPI answer echoes the input. The host routes read their body themselves (group 8 review) and answer `{"detail": [{"field", "reason"}]}` with a code: `invalid_query`, `invalid_mac`, `required`, `invalid_limit`, `invalid_offset`, `invalid_json`, `invalid_body` or `unknown_field`. An unexpected field is not named (its field is `request`), because its name could itself be an address.
- **Internal errors** (group 8 review). An error is logged with its type, its category and the route only, never the exception's text, the database driver's message (PostgreSQL's `DETAIL` holds key values) or a traceback:
  - a database that cannot be reached answers 503 with its category, as before; a statement the database refused (category `database error`) answers a generic 500;
  - any other exception is contained in a middleware and answers a generic 500, so Starlette does not raise it again and uvicorn does not log its traceback. This applies to every route, not only the host routes, so a traceback no longer reaches the log for any route;
  - the single engine of the backend (API, collector, flow receiver, administration commands and migrations) has `hide_parameters=True` and no `echo`, and the `sqlalchemy`, `sqlalchemy.engine` and `sqlalchemy.pool` loggers stay at WARNING whatever `NETSCANNER_LOG_LEVEL` is, so no statement, parameter or row is logged, even at DEBUG;
  - uvicorn's access log records the request line, without a body; its error log receives no exception from the application.
- **PostgreSQL log** (group 10 review). The `db` service runs with `log_statement=none`, `log_min_error_statement=panic`, `log_error_verbosity=terse`, `log_parameter_max_length=0`, `log_parameter_max_length_on_error=0` and `log_min_duration_statement=-1`: no statement or parameter is logged, and an error is logged without its DETAIL (which holds the key values of a unique violation), HINT, QUERY or CONTEXT. The primary message stays, so failures remain visible. A deployed stack gets it on its next `docker compose up`, which recreates the `db` container and keeps its volume. The stack test checks the effective settings, forces a unique violation on a documentation MAC address, and scans the `db` log with the others.
- **Tests.** A test runs a lab discovery and the host endpoints, then scans the captured logs for the lab host addresses and finds none. The stack test does the same on the Compose logs of `api`, `collector`, `web` and `db`. Others raise, in each host route, SQLAlchemy and driver exceptions whose message, parameters and `DETAIL` hold synthetic documentation addresses, at DEBUG, through the test client and through a real uvicorn server: the answer is a generic 500, no address appears in the logs in any form, and the next valid request works.

Alternatives:
- *`GET` with the query in the URL and an access-log format without query strings.* It leaves the MAC address in the detail path and depends on two log configurations. Discarded.
- *Pseudonymous host keys (HMAC of the MAC address).* It needs a key and does not remove the data from the database. Discarded as disproportionate.

### D11. API — Decision

Every route requires a session. Responses are `no-store` (existing).

- **`POST /api/hosts/search`.**
  - Body: `{query?, limit, offset}`; `limit` 1 to 500, 100 by default.
  - `query` is an IPv4 or IPv6 address (without a zone), or a MAC address in the colon, hyphen, dotted or bare form in either case, matched exactly. No query lists every host, most recently seen first (last seen time, then MAC address, descending), and so does a query; `total` counts every match.
  - Anything else answers 422 `invalid_query`.
  - Each item holds the MAC address, the current and past addresses, the VLANs, the location kind and its ports, the first and last observation, and stale flags.
- **`POST /api/hosts/detail`.** Body: `{mac}`. It returns the location with method, reason, flags and evidence, the sightings with their port roles, the IP-MAC entries with their provenance, and the history. An unknown MAC address answers 404.
- **`GET /api/devices/{id}/hosts`.** It returns each port with sightings, after the `ifStackTable` translation: its role, method and evidence, the number of hosts, and its hosts (MAC address, location kind, addresses). It also returns the latest query of `dot1dBasePortTable`, `ifStackTable`, `dot1qTpFdbTable`, `dot1dTpFdbTable` and `dot1qVlanCurrentTable` on that device, or "never queried", as the neighbour endpoint does for its tables.
  - Every port with a present forwarding entry is listed (group 8 review), also a port that only sees managed MAC addresses, with its role, method and evidence, its number of present entries and its number of end hosts (0 there). The ports come from the same reading as the port roles (`read_device_ports`, on which `read_port_roles` is built). A port without a translated interface is listed per bridge port, and its evidence is anchored on its first entry.
  - A host whose entry is present but unconfirmed (the latest walk did not answer) is listed with `confirmed` false and its last seen time.
- **Measure for HL5** (group 8 review). Each search and each device view logs at INFO its duration, the number of hosts and ports it processed (every match, not only the page) and the page size, without any address. The search computes the whole inventory and pages it in memory; it is not optimised until the first real run has measured it.

The location kind, origin and method are fields, never only text, so the interface can mark them.

### D12. Web — Decision

- **End-hosts page** (`/hosts`).
  - A search box for an IP or MAC address, and a table of hosts.
  - Each location shows a badge, **Direct**, **Probable** or **Not located**, apart from the origin badge **Inferred**. The IP addresses and forwarding entries carry the **Observed** badge.
  - A host known only from IP-MAC (ARP) tables is **Not located**, with its reason in words, in the table and in the detail; it never shows a probable location or an empty field (group 9 review).
  - A stale location shows the stale mark and its age.
  - A detail panel shows the method and reason in words, the flags in words (including the unconfirmed devices and mixed runs), the evidence on demand, the confirmed sightings (switch, port, VLAN, entry, time, port role and its signals), the unconfirmed sightings apart with their reason in words, the IP-MAC entries and the history.
  - Text that is neither address is refused in the page with the accepted formats; a 422 `invalid_query` gives the same message (D10).
- **Device detail.** It gains a "Hosts per port" section, loaded on its own so a failure leaves the rest of the detail visible.
  - Each port shows its role, marked inferred, with its signals and evidence on demand, its number of entries and of hosts, and its hosts with their location kind. Ports are in natural order (`ge-0/0/2` before `ge-0/0/10`).
  - On an `infrastructure` or `unknown` port the hosts are introduced as "seen through this port", since they need not be connected to it; on an `access` port the list is shown as before (group 9 review).
  - The latest forwarding-table attempt and the state of each table tell apart, in words: never queried, not available, no answer, read only in part (with its category, such as the row limit), failed (with its category), skipped by a load limit (with the limit), and answered in full without learned entries. Only the last one is a switch without hosts. When the latest attempt is not complete and ports are listed, the page says that those hosts come from an earlier complete query and are unconfirmed. The category and the limit come from the attempt's `detail`; no backend change was needed.
  - **Stack check per device** (group 9 review). In this view the "not checked against the interface stack" notice is per device: it is shown when `ifStackTable` did not answer in full, from the table's state, because the device endpoint does not carry the `stack_failure` of each port. The host detail shows it per sighting, with the failure in words. A notice per port is possible later work.
  - Without `dot1qTpFdbTable` the page says that the VLAN of each entry is not known.
- All strings are in the es and en locales.
- **Lab and tests.** Component tests cover every scenario of the web-ui delta in both languages, with lab names and documentation addresses. The lab cannot produce a port not checked against the interface stack (`lab-sw-02`'s empty `ifStackTable` is not a failure) nor a device whose forwarding tables are not available (`lab-sw-03` answers them empty), so those cases use built data; on the lab, `lab-sw-03` shows the complete answer without entries.

### D13. Evaluation snapshots — Decision

The snapshot schema goes to version 2:
- each device gains `fdb` (its forwarding entries with provenance);
- a top-level `host_locations` holds the locations computed at closing time with the same read, with confirmed and unconfirmed sightings and flags;
- each device gains its `fdb_attempts` row for the run (`fdb_attempt`), and the top level holds every attempt of the run (`fdb_attempts`), also of devices that did not answer;
- version 1 snapshots stay readable;
- the end-host parts are removed by the retention (D9), and the rest is kept.

The store does not compute locations: `Store.finish_run` receives the function that does (`netscanner.hosts.snapshot`) from the discovery runner and calls it through the snapshot's connection, so the store does not depend on `hosts`.

**Only what the run observed** (group 7 review). So that a snapshot can be dated by its run's start and purged within the retention (D9), its end-host data is limited to what its run observed, and anything last seen before the retention limit (closing time minus `NETSCANNER_HOST_RETENTION`) is left out as well:
- a device's `fdb` holds its entries present under D17 (`present` is always true) whose last observation belongs to the run; history and entries of earlier runs are left out;
- a device's `ip_mac` holds the entries whose last observation belongs to the run;
- `host_locations` holds only hosts with a sighting the run observed (last seen at or after the run's start). A host the run did not observe is left out, even when the live view still locates it from an earlier run.
- For each location included, the kind, reason and flags (`unconfirmed_devices`, `mixed_runs`, `stack_unverified`; the reason `unconfirmed_alternative`) and `unconfirmed_devices` are those of the live view, computed with every sighting, so they match it. Staleness is left out: it depends on the reading time.
- Its sightings, candidates and evidence hold only the sightings the run observed. A candidate with none is dropped, so no identifier of an earlier run or past the retention is copied. IP-MAC associations are not part of a location.
- Sightings not listed are counted with the evidence's mechanism, per reason, in `omitted_by_reason`: `evidence_limit` (the 64-input or 16 KiB limit, D7), `previous_run` (last seen before the run started) and `retention_expired` (last seen before the retention limit). The location document repeats the last two in `omitted_sightings`, also when it has no evidence (`not_located`). Evidence with any omission is `truncated`.

The reader returns a field `host_data` that tells the cases apart:

| `host_data` | When |
|---|---|
| `removed` | the snapshot holds `host_data_removed_at`; the reader returns that time with it |
| `present` | the snapshot holds any end-host data: forwarding entries, locations, or end-host IP-MAC entries (not `local`, not holding a MAC address of a device in the snapshot), whatever its version |
| `none_collected` | no `host_data_removed_at` and no end-host data at all |

The test is on data, not on the version (final review): a version 2 snapshot without forwarding entries or locations but with end-host IP-MAC entries is `present`, and so is a version 1 snapshot with end-host IP-MAC entries, until the retention purges it and it becomes `removed`. Managed MAC addresses are taken from the devices and interfaces in the same snapshot.

An evaluation can therefore tell "purged by the retention" from "this run never had host data".

Location accuracy (OE6) can then be measured against a reference inventory after the data changed.

### D14. Lab cases — Decision

The generator adds the cases without drawing any new random value, so every other value of the files stays byte-identical. A test checks that only these lines change:
- the forwarding table lines;
- `lab-sw-01`'s bridge port 24;
- the new logical unit's and aggregate's `ifTable` and `ifXTable` rows;
- `lab-sw-01`'s bridge ports 25 and 26 and `dot1dBaseNumPorts`;
- `lab-sw-01`'s new `ifStackTable` rows.

`srx-01` is not touched; its pinned hash test stays.

Logical unit (D16): `lab-sw-01` gains `ge-0/0/23.0`, `ifIndex` 550, `ifType` 53 (propVirtual), written with fixed values and no random value. Bridge port 24 now points to it. `ifStackTable` holds three rows, all `active`: `550.524` (`ge-0/0/23.0` over `ge-0/0/23`), `0.550` and `524.0`. LLDP keeps reporting `srx-01` on the physical `ge-0/0/23`, so the "only an uplink" case passes only when the translation works. `lab-sw-02` has no `ifStackTable`, so its entries carry `stack_table_unavailable`.

Aggregate (D6, D16, third review), a vendor-neutral case:
- `lab-sw-01` gains `ae0`, `ifIndex` 560, `ifType` 161 (`ieee8023adLag`), written with fixed values.
- Its members are `ge-0/0/24` (525) and `ge-0/0/25` (526), with active `ifStackTable` rows `560.525` and `560.526`, plus `0.560`, `525.0` and `526.0`.
- Bridge port 25 points to `ae0`. Bridge port 26 is removed, because a member is not a bridge port of its own, and `dot1dBaseNumPorts` becomes 25.
- LLDP keeps reporting `lab-sw-02` on the member `ge-0/0/24`, so the role of `ae0` is `infrastructure`, and the evidence names the member `ge-0/0/24`.
- `lab-sw-01` no longer learns `lab-sw-02`'s MAC address (`020000aa0200`) on bridge port 25 (final review). Otherwise `managed_mac` alone would make `ae0` `infrastructure`, and the case would not prove the member rule. `ae0`'s only signals are then `neighbour_managed` and `neighbour_capability`, both from the LLDP entry on `ge-0/0/24`. `managed_mac` stays covered by `srx-01`'s MAC address on `ge-0/0/23` and by `lab-sw-01`'s MAC address on `lab-sw-02` port 1.
- A role test takes the lab data, removes that one LLDP entry, and checks that `ae0` is no longer `infrastructure` (`access` with members established by a complete walk): the role comes from the member signal and nothing else.

The rule is tested in the lab without any vendor's behaviour; what Junos really reports is HL8. The case of an aggregate with incomplete members and no signals is covered by unit tests and the scripted agent.

| Case | Data | Expected |
|---|---|---|
| Direct | A `lab-sw-01` host on access port `ge-0/0/1` | `direct` on `lab-sw-01` `ge-0/0/1` |
| Direct with uplink sightings, through an aggregate | The five `lab-sw-02` hosts are also learned on `lab-sw-01` bridge port 25, which is `ae0` (new entries) | `direct` on their `lab-sw-02` port; the `lab-sw-01` sighting on `ae0` is listed as infrastructure, with the signal found on the member `ge-0/0/24`. In the lab `lab-sw-02`'s `ifStackTable` is `empty` (D1, lab limitation), so its ports are their own and the location has no `stack_unverified`; with the table `not_available` it would carry that flag, which scripted-agent and unit tests cover |
| Only an uplink, through a logical unit | Two further `srx-01` ARP hosts, not used elsewhere, learned only on bridge port 24 of `lab-sw-01`, which points to `ge-0/0/23.0` (new entries) | The port is translated to `ge-0/0/23` by `fdb-ifstack-lower-layer`, and the location is `probable`, `only_infrastructure_ports`, `lab-sw-01` `ge-0/0/23` |
| Two access ports | The first `lab-sw-01` host, learned in filtering database 4 (VLAN 20) on `ge-0/0/0`, is also learned in filtering database 3 (VLAN 10) on `ge-0/0/21` (new entry) | `probable`, `multiple_access_ports`, `ge-0/0/0` and `ge-0/0/21` with VLANs 20 and 10 |
| Behind an access point | The existing host on `ge-0/0/19`, where `lab-ap-01` is the neighbour | `probable`, `only_infrastructure_ports` |
| IP from `srx-01` ARP | Every `lab-sw-01` host comes from `srx-01`'s `ipNetToPhysicalTable` | A search by that IP finds the host with `srx-01` as the IP-MAC source |
| `self` and `mgmt` discarded | The existing entries on `lab-sw-01` and `lab-sw-02` | Not stored; counted as discarded |
| BRIDGE-MIB only | `lab-sw-02` (existing) | `dot1qTpFdbTable` `empty` in the lab (`not_available` against an agent that answers `noSuchObject`; D1, lab limitation), `dot1dTpFdbTable` read, VLAN NULL with `bridge_mib` |
| Port faced by a managed MAC | `lab-sw-01`'s MAC address on `lab-sw-02` port 1 (existing) | `lab-sw-02` port 1 is infrastructure by `managed_mac` |
| No forwarding table | `lab-sw-03` (existing) | Both forwarding tables `empty` in the lab, so the attempt is `complete` without rows (`not_available` against an agent that answers `noSuchObject`; D1, lab limitation) |

The manifest lists the new entries as synthetic, with MAC and IP addresses derived from `srx-01`. Port mapping failures, shared filtering databases, row limits and empty tables are covered by unit tests with the scripted agent, not by the lab.

### D15. Settings — Decision

| Setting | Default | Range |
|---|---|---|
| `NETSCANNER_FDB_MAX_ROWS` | 50000 | 100 to 1 000 000, and not above `NETSCANNER_SNMP_MAX_ROWS` |
| `NETSCANNER_HOST_RETENTION` | P30D | greater than `NETSCANNER_STALE_AFTER`, up to P365D |

- A service refuses to start with a value out of range and names the setting without echoing the value.
- The retention must be strictly greater than the stale period (final review). If they were equal, data would be deleted the moment it became stale, the stale mark would never be seen, and RF-30 (mark as stale without deleting) would be empty in practice.
- Compose gives both settings to `api` and `collector` from one anchor, as it does for the monitoring settings.
- The defaults are lab defaults, to review after the first real run (HL5).

## Hypotheses to verify on real devices

None of these is taken as true; each goes to `docs/vendors/README.md` as Pending.

| Id | Hypothesis | How to verify |
|---|---|---|
| HL1 | Juniper switches (ELS) and the Juniper firewall in switching mode implement `dot1qTpFdbTable` with learned entries as status `learned` (3); `dot1dTpFdbTable` is empty or limited to one VLAN | Walk both tables on each model; compare with `show ethernet-switching table`; count entries per status |
| HL2 | `dot1dBasePortIfIndex` gives the `ifIndex` of a logical unit (`ge-0/0/0.0`) or of the physical port, and in the first case `ifStackTable` names the physical port as its lower layer (D16) | Compare the mapped `ifIndex` with `ifName` in `ifXTable`, and the translated port with the LLDP local port; count each `stack_failure` reason |
| HL3 | The filtering database id differs from the VLAN tag, and `dot1qVlanFdbId` maps each VLAN to a distinct filtering database (no shared VLAN learning) | Compare `dot1qVlanFdbId` with the VLAN configuration; count `fdb_id_shared` and `fdb_id_not_mapped` |
| HL4 | The Fortinet firewall and the Juniper firewall expose their ARP table through `ipNetToPhysicalTable` or `ipNetToMediaTable`, complete across VDOMs and routing instances, with entry types `dynamic` and `static` | Compare the walked entries with the device's ARP command output, per VDOM or routing instance; check the SNMP community or context needed per VDOM |
| HL5 | Real forwarding tables stay well below 50 000 rows per switch and are walked within the datagram budget | Row counts and walk times of the first real run; `fdb_row_limits` empty; the durations the host search and the device view log (D11) |
| HL6 | Forwarding entries (ageing about 300 s) and ARP entries live long enough for a discovery run to find active hosts | Share of reference hosts found per run; repeat runs at different times |
| HL8 | On Junos, LLDP neighbours of an aggregated link are reported on the member interfaces (`ge-0/0/x`), not on `ae0`, and `dot1dBasePortIfIndex` points to `ae0.0`, whose lower layer is `ae0` with `ifType` `ieee8023adLag` | On a switch with an aggregated uplink, compare `lldpRemTable` local ports with the `ifStackTable` members, and check that the uplink's role is `infrastructure` by a member signal |
| HL7 | IP phones with a PC port advertise telephone together with bridge, and access points advertise WLAN access point, so the role rule classifies their ports as intended | Capabilities of the LLDP neighbours on access ports in the first real run |

| HL9 | Agents answer `noSuchObject` to a GET of a table they do not implement; some may answer `noSuchInstance` instead, as snmpsim does, so `not_available` is taken for `empty`. On a device without forwarding tables the attempt would then be `complete` with no rows instead of `not_available` | GET a column of an unimplemented table (for example `dot1qTpFdbPort` on a BRIDGE-MIB-only switch) and record the exception value; compare with the device's documented MIB support |

HL6 and HL7 are additions to the five hypotheses the request listed. HL8 comes from the third review. HL9 comes from the group 5 review.

## Data model and security impact

- **Migration 0010.**
  - Adds `fdb_entries`:
    - `device_id`, `fdb_id` (nullable), `mac_address` (`MACADDR`);
    - `bridge_port`, `if_index`, `interface_id` (foreign key to `interfaces`), `port_failure`;
    - `vlan_id` (1 to 4094), `vlan_failure`;
    - `port_if_index`, `port_interface_id` (foreign key to `interfaces`), `stack_failure`;
    - the four groups `entry`, `port_map`, `vlan_map` and `stack_map`.
  - The unique key is `(device_id, fdb_id, mac_address, bridge_port)`, nulls not distinct; there is an index on `mac_address`.
  - Adds `aggregate_members`:
    - `device_id`, `aggregate_interface_id` (foreign key to `interfaces`), `member_if_index`, `member_interface_id` (nullable);
    - one observed provenance group;
    - unique `(device_id, aggregate_interface_id, member_if_index)` (D16).
  - Adds `fdb_attempts`: `run_id`, `device_id`, `status`, `query_id` (nullable; composite foreign key with the device to `snmp_queries`), `detail`, `recorded_at`; unique `(run_id, device_id)`; checks on status.
  - Adds indexes on `ip_mac_entries (mac_address)` and `(ip_address)`.
  - Downgrade drops both tables and the indexes.
- **Store and registry.**
  - `fdb_entries` joins the record tables that evidence may cite.
  - `IF-MIB::ifStackTable` joins the table registry (column `ifStackStatus`) and the MIB object list.
  - New methods: `fdb-bridge-port-ifindex`, `fdb-id-vlan` and `fdb-ifstack-lower-layer` (observed); `host-port-role`, `host-location-access-port` and `host-location-candidates` (inferred).
  - Each method has its assumptions written in `docs/provenance.md`.
- **Security.**
  - Read-only SNMP walks only, to authorised targets of the run, under the existing scope, credential and budget rules (RNF-02, RNF-03, RNF-06).
  - Host identifiers are never logged and never in URLs (D10).
  - Routes are protected by session (admin-authentication).
  - Retention bounds how long host data is kept (D9).
  - The lab uses only addresses allowed by data-confidentiality: locally administered MAC addresses and the anonymised `srx-01` data.

## Risks / Trade-offs

- [Locations are as old as the latest discovery run, and entries age out in minutes (HL6).] → The age and stale mark are shown. Periodic collection is a follow-up.
- [The bridge port maps to a logical unit (HL2), so role signals do not meet.] → `ifStackTable` translation (D16). When it cannot be made, the flag `stack_unverified` shows it.
- [A device whose `ifStackTable` is `not_available` flags all its locations `stack_unverified`, even where its ports are physical. In the lab `lab-sw-02`'s table is `empty` instead (D1, lab limitation), so it does not.] → The flag is honest: nothing confirmed the port. HL2 measures how often it appears on real devices.
- [An unmanaged switch or hub behind an access port makes its hosts look directly connected.] → Known limitation, documented in `docs/architecture.md`. The device detail shows the number of hosts per port, so the administrator can spot it.
- [Read-time computation over many forwarding entries is slow.] → The indexes, pagination, and computing port roles only for the ports of the page's hosts. The number of entries is bounded by `NETSCANNER_FDB_MAX_ROWS` per device.
- [The end-host parts of snapshots are removed by the retention before an evaluation is analysed.] → The README says so. The retention is configurable for an evaluation period.
- [A device whose attempts keep failing leaves its hosts `not_located` or flagged.] → The reason is shown on each sighting and in the device's attempt. It is the intended trade-off: no location from a table that stopped answering.
- [A `POST` used for reads looks unusual.] → D10 explains it. The cross-site check covers it like every `POST`.

## Migration Plan

Migration 0010 is additive. Existing data is unchanged, and the new indexes are built on `ip_mac_entries`. Rollback is the downgrade: drop the new table and indexes. No existing API field changes. The snapshot version 2 reader keeps reading version 1.

## Review decisions

The open questions of the first draft were resolved in review:

1. The default retention is P30D and configurable. The period is to be confirmed with the organisation.
2. Evaluation snapshots follow `NETSCANNER_HOST_RETENTION` (D9), documented in the README.
3. No threshold for ports with many MAC addresses and no neighbour. The device detail shows the number of hosts per port, and the case is a known limitation in the docs.
4. Access point ports are infrastructure (D6).
5. Exact search only (D11).
6. No periodic collection in this change; it is later work in the proposal (D1).
7. HL2 is handled in this change with `ifStackTable` (D16), with a lab case.

Second review (external reviewer and author):

8. The bridge port joins the key of `fdb_entries`, so a host that moves between ports of one switch keeps both rows in its history (D3, D8).
9. A per-device time cut: confirmed and unconfirmed sightings, `fdb_attempts`, and the flags `unconfirmed_devices` and `mixed_runs` (D17, D7). `fdb_incomplete` is removed.
10. `ifStackTable` rows:
    - only `active` rows count;
    - a row with higher layer 0 is ignored;
    - a row with lower layer 0 only ends the walk;
    - several lower layers are an ambiguous branch, `stack_branch_ambiguous`, except an `ieee8023adLag` aggregate (D16).
11. The exact description of the stored host data (D10), and the exact scope of the retention, including the end-host parts of evaluation snapshots (D9).

Third review:

12. An aggregate described as such carries no `stack_failure` (accepted as proposed).
13. An unconfirmed sighting on an `access` or `unknown` port is a relevant alternative. The location cannot be direct, and becomes `probable` with `unconfirmed_alternative`. On an `infrastructure` port, or when the device never saw the MAC address, it is a coverage warning only (D17).
14. The aggregate-member relation is stored as observed data (`aggregate_members`). A member's signal makes the aggregate `infrastructure`. Without signals and without established members the role is `unknown` (D6, D16). Junos behaviour is HL8.
15. The snapshot reader tells a purged snapshot from one that never had host data (D13).
16. Final review: the lab aggregate's role comes only from the LLDP signal of its member. `lab-sw-01` stops learning `lab-sw-02`'s MAC address on `ae0`, and a test removes that LLDP entry and gets another role (D14).
17. Final review: `host_data` is decided on data, not on the version. Any end-host data (including end-host IP-MAC entries) gives `present`; `none_collected` needs no end-host data at all (D13).
18. Final review: `unconfirmed_devices` and `unconfirmed_alternative` consider only devices with at least one complete forwarding-table attempt (D17).
19. Final review: version 1 snapshots hold the same personal data in their end-host IP-MAC entries, so the retention purges them too and they then read as `removed` (D9, D13).
20. Final review: `NETSCANNER_HOST_RETENTION` must be strictly greater than `NETSCANNER_STALE_AFTER`, so that stale data is seen as stale before it is deleted (D9, D15).

Group 9 review:

21. Hosts on an `infrastructure` or `unknown` port are "seen through" it; hosts known only from ARP are "not located" with their reason; partial, failed and skipped forwarding-table queries are told apart from a complete answer without entries (D12).
22. The search box turns off autocomplete, spelling and capitalisation, and the query and detail stay out of browser storage, history state and the URL, tested; documented as additional measures, not guarantees (D10).
23. The stack notice of the device view stays per device, from the `ifStackTable` state, without a backend change; per sighting in the host detail; per port is later work (D12).

Group 10 review:

24. PostgreSQL logs no statement, parameter or DETAIL; the stack test scans the `db` log too and forces a unique violation (D10).
25. The documentation separates what automated tests show, what is not an absolute guarantee, and the hypotheses to verify on real devices, and names the personal data that `NETSCANNER_HOST_RETENTION` does not delete (D9, D10).

## Open Questions

- None for the proposal. Hypotheses HL1 to HL8 stay to verify on real devices.

## Why

OE3 asks where each end host of the network is connected. Discovery already reads the IP-MAC tables (RF-12) and the registry already declares the BRIDGE-MIB and Q-BRIDGE-MIB tables, but no forwarding table is read, so NetScanner cannot answer "where is 10.99.0.x?" or "what is behind this access port?". This change reads the forwarding tables, keeps an inventory of end hosts identified by MAC address and locates each one on a switch port, always as an inference with its method and evidence.

## What Changes

- **Forwarding tables (RF-13).** Discovery reads, on every device that answers `dot1dBasePortTable` with rows:
  - `dot1qTpFdbTable`, and `dot1dTpFdbTable` when the first is `not_available` or `empty`, as the IP-MAC tables already fall back;
  - `dot1dBasePortTable`, to translate each bridge port to an `ifIndex`;
  - the `dot1qVlanFdbId` column of `dot1qVlanCurrentTable`, to translate each filtering database to a VLAN, only when Q-BRIDGE-MIB was used.

  Only entries with status `learned` are stored; `self`, `mgmt`, `other` and `invalid` entries are counted and discarded. Each walk is recorded with its outcome, so an empty table, a table that is not available and a device that did not answer stay distinct, as for the other tables.
- **Logical units to physical ports.** On bridges only, discovery also reads `IF-MIB::ifStackTable`. Before port roles and locations are computed, a bridge port that points to a logical unit (`ge-0/0/23.0`) is translated to its physical port (`ge-0/0/23`) by following the lower layers. The translation is observed, as a MIB cross-reference. When it cannot be made, a failure reason says why and the location is flagged.
- **Row limit per forwarding table (RNF-06).** A new setting, `NETSCANNER_FDB_MAX_ROWS`, bounds each forwarding table walk below the client's global row limit. A walk that reaches it:
  - ends as `partial` with category `row_limit`;
  - is named in the run summary, with the limit and the device;
  - has the rows received stored.

  The device's sightings stay unconfirmed until a complete walk. Nothing is truncated silently.
- **Correlation with IP-MAC (RF-12).** The IP-MAC entries already stored are reused as they are, joined by MAC address. Two indexes are added for that join and for search by address. Entries of type `local` are not used as host addresses.
- **End-host inventory (RF-14).** It is computed when reading, from stored forwarding and IP-MAC entries. A host is a unicast MAC address that is not a known MAC address of a managed device. Each host has its IP addresses, VLANs, and first and last observation, each with its own provenance.
- **Location (RF-15).** A host's location is always **inferred**. It is **direct** when the MAC address is seen on exactly one access port, and **probable** when it is seen only on ports towards other network devices, on several access ports, or on a port that cannot be mapped to an interface. Each location carries its method and its evidence: switch, port, VLAN, forwarding entry, time, and why it is direct or probable. The forwarding entries and the IP-MAC entries it rests on stay **observed**.
- **Port role.** A port is an infrastructure port when stored data says another network device is behind it: a present LLDP or CDP neighbour that is a managed device or advertises a network capability, a managed device that reports this port as its neighbour's port, or a learned MAC address of a managed device. Otherwise it is an access port. The role is inferred, with method and evidence. For a link aggregate (`ieee8023adLag`), a signal on the aggregate or on any member makes it infrastructure, with the member named in the evidence; without signals and without members established by a complete `ifStackTable` walk, its role is `unknown`, not access. The aggregate-member relation is stored as observed data with its `ifStackTable` query, so the role can use it when reading.
- **History (RF-17, basic).** Every forwarding entry and IP-MAC entry of a host, current or past, with its first and last observation. The bridge port is part of a forwarding entry's key, so a host that moves to another port of the same switch shows both ports.
- **End hosts per access port (RF-22).** The device detail lists, for each port, its role and the hosts seen there.
- **Staleness and retention (RF-30).** Data not confirmed within `NETSCANNER_STALE_AFTER` is marked stale and kept. A new setting, `NETSCANNER_HOST_RETENTION` (default P30D, configurable, strictly greater than the stale period; the period is to be confirmed with the organisation), deletes end-host data not seen within it, because it may be personal data:
  - forwarding entries;
  - IP-MAC entries other than type `local`.

  In both cases, entries holding a managed device's MAC address are kept. In evaluation snapshots, the retention removes only the end-host parts and keeps the rest of each snapshot. The README documents the exact scope.
- **Time coherence.** A location is classified only from sightings confirmed by the latest forwarding-table attempt of their device. Each run records that attempt per device.
  - Sightings of a device whose latest attempt did not answer, was skipped by a run limit or was partial are shown with that reason, but not used to classify.
  - If such a sighting was on an access or unknown port, it is a relevant alternative: the location cannot be direct and becomes probable with reason `unconfirmed_alternative`. If it was on an infrastructure port, the location keeps its kind.
  - The flag `unconfirmed_devices` is a coverage warning naming every bridge whose latest attempt was not complete, whether or not it had seen the host.
  - Locations built from different runs are flagged `mixed_runs`.
- **Personal data.** For an end host, the system stores only its identifying attributes, with their provenance, the evidence of the inferences and the failure reasons. The identifying attributes are the MAC address, the IP addresses, and the VLAN, bridge port and port where it was seen; the provenance is source device, table, queries and times. No host MAC or IP address is written to any log. Searches and host details go in request bodies, never in URLs, so that the web server and API access logs never record them.
- **API.** `POST /api/hosts/search`, `POST /api/hosts/detail` and `GET /api/devices/{id}/hosts`, protected by session as every other route.
- **Web.** A new end-hosts page with exact search by IP or MAC address, the location detail with its evidence, and visible marks for direct/probable and observed/inferred. The device detail gains the hosts per port and their number. Spanish and English.
- **Evaluation (OE6).** Evaluation snapshots include the forwarding entries and the locations computed when the run closed, so location accuracy can be measured later. The reader tells a snapshot whose host data was removed by the retention apart from one that never had host data.
- **Lab.** The synthetic generator adds the cases listed in the design: a host on one access port, a host only on an uplink, a host on two access ports, `srx-01` ARP addresses whose MAC addresses `lab-sw-01` learns, `self` entries to discard, a switch without Q-BRIDGE-MIB that uses BRIDGE-MIB, and a `lab-sw-01` bridge port that points to the logical unit `ge-0/0/23.0` with its `ifStackTable` entry, and an aggregate `ae0` whose member `ge-0/0/24` has `lab-sw-02` as LLDP neighbour, which tests the aggregate rule without depending on a vendor. `srx-01` is not modified.
- **Storage.** Migration 0010 adds `fdb_entries` (keyed by device, filtering database, MAC address and bridge port), `fdb_attempts`, `aggregate_members` and the indexes on `ip_mac_entries`.

## Requirement IDs

- **OE3, RF-13 [E]:** forwarding tables with bridge port to `ifIndex` and logical unit to physical port, filtering database to VLAN, `self` entries discarded.
- **RF-12 [E]:** reviewed and reused for correlation; no new IP-MAC collection.
- **RF-14 [E]:** end-host inventory by MAC address.
- **RF-15 [E]:** location by IP or MAC address, direct or probable, inferred with evidence.
- **RF-17 [D]:** basic history of locations and addresses.
- **RF-22 [D]:** end hosts per access port in the device detail.
- **RF-30 [D]:** staleness of host data; retention of host data.
- **RF-06 [E], RF-28 [E], RF-29 [E]:** table states, provenance and age of every host datum.
- **RNF-01 [E], RNF-03 [E], RNF-06 [E]:** no host identifiers in logs or URLs; only authorised addresses are queried; bounded forwarding-table walks.
- **RNF-10 [E]:** lab cases for each rule.
- **OE6:** location accuracy can be evaluated from snapshots.

## Out of scope

- **RF-16 [D]:** manufacturer from the OUI and DNS name. No external lookup and no stored name.
- **RF-18 [D]:** alerts of new hosts or of hosts that move.
- **RF-20 [E]:** links between devices inferred from forwarding tables. That belongs to a later topology change. This change only uses the MAC addresses of managed devices to say that a port is not an access port; it creates no link.
- **Later work:** periodic forwarding-table collection outside discovery runs. In this change, locations are as of the latest discovery run.
- A threshold that marks ports with many MAC addresses and no neighbour (an unmanaged switch). The device detail shows the number of hosts per port, and the docs list the case as a known limitation.
- Static forwarding tables (`dot1qStaticUnicastTable`) and vendor MIBs (FortiGate FortiLink switch tables).
- Search by partial address, prefix or range, by name or by vendor: search is exact only.
- Deleting or exporting a single host on request.

## Capabilities

### New Capabilities
- `host-location`: the end-host inventory computed from forwarding and IP-MAC entries, port roles, location rules, history, staleness, retention of host data, personal-data rules and their settings.

### Modified Capabilities
- `device-discovery`: the collection per device adds the bridge port table, `ifStackTable`, the forwarding tables with their fallback and the VLAN table, only on devices with bridge ports.
- `network-observations`: forwarding entries stored with bridge port, interface, physical port and VLAN, only learned entries, with the translations as observed cross-references; aggregate members stored from `ifStackTable`.
- `snmp-client`: a walk can be given a row limit lower than the client's global one.
- `collection-records`: the run summary names a forwarding-table row limit reached; evaluation snapshots include forwarding entries and locations.
- `data-provenance`: forwarding entries are records that evidence can cite; host data has its own retention.
- `inventory-api`: host search, host detail and hosts per device.
- `web-ui`: end-hosts page and hosts per port in the device detail.
- `snmp-lab`: forwarding cases for each location rule.
- `deployment`: the host settings reach the API and the collector from one Compose source; the stack test locates lab hosts and checks that no host address reaches the logs.

## Impact

- **Backend.**
  - New: `netscanner/hosts/` (port roles, location rules, inventory, history), `api/routes/hosts.py`, migration `0010_host_location.py`.
  - Changed: `discovery/engine.py` and `discovery/mapping.py` (forwarding tables, `ifStackTable`), `snmp/tables.py` (`ifStackTable`), `snmp/walker.py` (row limit per walk), `store/models.py`, `store/observations.py`, `store/registry.py` (methods), `store/evidence.py` (record table), `store/evaluation.py` (snapshot version 2), `collector/` (hourly retention), `core/config.py` (`NETSCANNER_FDB_MAX_ROWS`, `NETSCANNER_HOST_RETENTION`).
- **Frontend.** `HostsPage.tsx`, a hosts section in `DevicePage.tsx`, API types, es/en locales.
- **Lab.** `lab/generate_synthetic.py`, regenerated `lab-sw-01` and `lab-sw-02` data, the manifest and `lab/README.md`.
- **Deployment.** `docker-compose.yml`, `.env.example`, the deployment test, `scripts/stack_test.py`.
- **Docs.** README (personal data, settings, retention of snapshots), `docs/architecture.md`, `docs/provenance.md` (methods), `docs/vendors/README.md` (hypotheses HL1 to HL8, HL8 being where Junos reports LLDP neighbours of an aggregate), CHANGELOG.
- **Dependencies.** None new.

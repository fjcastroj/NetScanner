# host-location Specification

## Purpose

Builds the inventory of end hosts from forwarding and IP-MAC tables,
decides the role of each port and locates every host on its access port with
the evidence behind it. It also covers search by IP or MAC address, history,
staleness and retention of host data, and keeps host identifiers out of logs
and URLs.
## Requirements
### Requirement: RF-14 End-host inventory
The system SHALL compute, when reading and without storing a record per host, an inventory of end hosts identified by MAC address. A host is a unicast MAC address that appears in a stored learned forwarding entry or in an IP-MAC entry of type `dynamic`, `static` or `other`, and that is not a known MAC address of a managed device (an interface physical address or a chassis identifier of subtype MAC address). Each host SHALL have its IP addresses, its VLANs, and its first and last observation, each IP address and VLAN with the provenance of the entry it comes from.

#### Scenario: Host seen in a forwarding table and in an ARP table
- **WHEN** a lab discovery run has read `lab-sw-01`'s forwarding table and `srx-01`'s `ipNetToPhysicalTable`, and a MAC address learned on `lab-sw-01` has an entry in `srx-01`'s table
- **THEN** the inventory has one host with that MAC address, the IP address from `srx-01`'s entry as observed with `srx-01` and `IP-MIB::ipNetToPhysicalTable` as source, the VLAN from `lab-sw-01`'s entry as observed, and the earliest first seen and latest last seen of those entries

#### Scenario: MAC address of a managed device
- **WHEN** `lab-sw-01`'s MAC address is learned on `lab-sw-02` port 1
- **THEN** it is not listed as an end host

#### Scenario: Host known only from an ARP table
- **WHEN** a MAC address appears only in IP-MAC entries
- **THEN** it is listed as a host with its IP addresses and location kind `not_located`

#### Scenario: Entry of type local
- **WHEN** an IP-MAC entry has type `local`
- **THEN** its MAC address and IP address are not used as a host or as a host address

#### Scenario: No forwarding or IP-MAC data
- **WHEN** no device has stored forwarding or IP-MAC entries
- **THEN** the inventory is empty and no error is raised

### Requirement: Port role
The system SHALL classify, when reading, each port where a host is seen as `infrastructure`, `access` or `unknown`. The port SHALL be the physical port reached through `ifStackTable`, never the logical unit the bridge port points to. Each port SHALL be classified as inferred data with method `host-port-role` and evidence listing the signals found. A port SHALL be `infrastructure` when a present LLDP or CDP entry on it matches a managed device (`neighbour_managed`), or advertises router, bridge, WLAN access point or repeater, except bridge together with telephone (`neighbour_capability`); or when a managed device reports this device as its neighbour on a port that maps to this interface (`reported_by_managed`); or when a present learned forwarding entry on it holds a known MAC address of another managed device (`managed_mac`). It SHALL be `unknown` when the forwarding entry has no interface, and `access` otherwise. When the port is a recognised aggregate (`ifType` `ieee8023adLag`), its signals SHALL be those of the aggregate and of every present member stored for it (see Aggregate members): it SHALL be `infrastructure` when the aggregate or any member has a signal, with evidence naming the member that carries each signal; without any signal it SHALL be `unknown` with reason `aggregate_members_unknown` when the device's latest `ifStackTable` walk was not complete or did not establish the members, and `access` only when a complete walk established them. The role SHALL NOT create or change any topology link.

#### Scenario: Port with a managed neighbour
- **WHEN** the role of `lab-sw-01` `ge-0/0/23` is computed after the lab run
- **THEN** it is `infrastructure`, with the signals `neighbour_managed` (`srx-01`), `neighbour_capability` (router) and `managed_mac` (`srx-01`'s MAC address) in its evidence

#### Scenario: Bridge port on a logical unit
- **WHEN** `lab-sw-01`'s bridge port 24 points to `ge-0/0/23.0`, and LLDP reports `srx-01` on the physical `ge-0/0/23`
- **THEN** the role is computed for `ge-0/0/23` and is `infrastructure`, and the evidence names both `ge-0/0/23.0` and `ge-0/0/23`

#### Scenario: Port without LLDP towards a managed switch
- **WHEN** the role of `lab-sw-02` port 1 is computed, and `lab-sw-02` has no LLDP-MIB
- **THEN** it is `infrastructure` with the signal `managed_mac`, citing the forwarding entry of `lab-sw-01`'s MAC address

#### Scenario: Port of a phone with a PC port
- **WHEN** the only neighbour of a port advertises the bridge and telephone capabilities
- **THEN** the port is `access`

#### Scenario: Port of an access point
- **WHEN** the role of `lab-sw-01` `ge-0/0/19`, where `lab-ap-01` is the neighbour, is computed
- **THEN** it is `infrastructure` with the signal `neighbour_capability` (WLAN access point)

#### Scenario: Managed LLDP neighbour on an aggregate member
- **WHEN** `lab-sw-01`'s bridge port 25 points to the aggregate `ae0` (`ifType` `ieee8023adLag`), whose members from `ifStackTable` are `ge-0/0/24` and `ge-0/0/25`, and LLDP reports `lab-sw-02` on the member `ge-0/0/24` only
- **THEN** the role of `ae0` is `infrastructure`, its only signals are `neighbour_managed` (`lab-sw-02`) and `neighbour_capability` (bridge), both cited as LLDP signals contributed by the member `ge-0/0/24`, with the stored member relation; it has no `managed_mac` signal, because `lab-sw-01` does not learn `lab-sw-02`'s MAC address on `ae0`; and the forwarding entry carries no `stack_failure`

#### Scenario: Same aggregate without the member's LLDP signal
- **WHEN** the role of `ae0` is computed from the same lab data with the `lldpRemTable` entry of `lab-sw-02` on `ge-0/0/24` removed, so that no signal remains on `ae0` or its members, and the latest `ifStackTable` walk is complete
- **THEN** the role is `access`, not `infrastructure`, which shows that the member's LLDP signal alone made `ae0` `infrastructure`

#### Scenario: Aggregate with incomplete members and no signals
- **WHEN** a host is seen on an aggregate port, no signal exists on the aggregate or on any stored member, and the device's latest `ifStackTable` walk is `partial`
- **THEN** the role is `unknown` with reason `aggregate_members_unknown`, not `access`, and a location using only that port is `probable` with reason `port_unknown`

#### Scenario: Bridge port without interface
- **WHEN** a forwarding entry has `port_failure` `bridge_port_not_mapped`
- **THEN** its port role is `unknown`

#### Scenario: Neighbour table that did not answer
- **WHEN** the latest `lldpRemTable` query of a switch had no response and an earlier complete one stored a managed neighbour on a port
- **THEN** that stored entry still counts as a signal with its own last seen time, and the evidence cites it

### Requirement: RF-15 Location of a host
The system SHALL compute the location of a host only from its confirmed sightings. A sighting is a learned forwarding entry present under the store's presence rule.
- It is **confirmed** when the latest forwarding-table attempt of its device is `complete` and that attempt confirmed it.
- It is **unconfirmed** when, after the device's latest complete attempt, a later attempt ended as `no_response`, `skipped`, `partial`, `error`, `not_available` or `not_bridge`. Unconfirmed sightings SHALL be returned with that status as their reason and their port role, and SHALL NOT be counted as candidates.

The flag `unconfirmed_devices` SHALL be a coverage warning naming every device that has had at least one `complete` forwarding-table attempt and whose latest attempt is not `complete`, whether or not it had seen the host; on its own it SHALL NOT change the location's kind. A device that has never had a `complete` attempt, such as one whose attempts have always been `not_available` or `not_bridge`, SHALL NOT appear in `unconfirmed_devices` and SHALL NOT give `unconfirmed_alternative`. An unconfirmed sighting from the device's latest complete walk SHALL be:
- an **unconfirmed alternative** when it was on an `access` or `unknown` port: the location SHALL NOT be `direct`, and a location that would otherwise be `direct` SHALL be `probable` with method `host-location-candidates` and reason `unconfirmed_alternative`, listing the confirmed port as candidate and the unconfirmed sighting apart with its reason;
- consistent with the path when it was on an `infrastructure` port: the location SHALL keep its kind and reason.

The location SHALL always be inferred:
- `direct`, with method `host-location-access-port` and reason `single_access_port`, when the confirmed sightings show exactly one access port and no `unknown` port, and no unconfirmed alternative exists;
- otherwise, when there is at least one confirmed sighting, `probable`, with method `host-location-candidates`, listing every candidate port and one reason: `multiple_access_ports`, `only_infrastructure_ports`, `port_unknown` or `unconfirmed_alternative`;
- without confirmed sightings, `not_located` with reason `no_confirmed_sighting` when unconfirmed sightings exist, or `no_current_sighting` otherwise.

When the confirmed sightings used come from attempts of different runs, the location SHALL carry the flag `mixed_runs`, which does not change its kind. Ports SHALL be compared after the `ifStackTable` translation, and a location with a sighting whose translation failed SHALL carry the flag `stack_unverified`. Its evidence SHALL hold one input per sighting, citing the forwarding entry and holding a snapshot of device, bridge-port interface, port after translation, VLAN, bridge port, stack reason if any, last seen time and port role with its signals. The forwarding entries and IP-MAC entries it uses SHALL stay observed.

#### Scenario: Host on one access port
- **WHEN** the location of the `lab-sw-01` host learned only on `ge-0/0/1` is computed
- **THEN** it is `direct` and inferred, with method `host-location-access-port`, reason `single_access_port`, and evidence naming `lab-sw-01`, `ge-0/0/1`, its VLAN, the forwarding entry, its last seen time and the role `access`

#### Scenario: Host on an access port also seen on an uplink
- **WHEN** a `lab-sw-02` host is learned on a `lab-sw-02` access port and on `lab-sw-01` bridge port 25, which is the aggregate `ae0`
- **THEN** it is `direct` on the `lab-sw-02` port, without the flag `stack_unverified` because the lab's `ifStackTable` on `lab-sw-02` is `empty`, and the evidence also lists the `lab-sw-01` sighting on `ae0` with role `infrastructure`, its signal found on the member `ge-0/0/24`

#### Scenario: Host only on an uplink, through a logical unit
- **WHEN** a host is learned only on `lab-sw-01` bridge port 24, which points to `ge-0/0/23.0`
- **THEN** it is `probable` with reason `only_infrastructure_ports` and candidate `lab-sw-01` `ge-0/0/23`, without the flag `stack_unverified`

#### Scenario: Switch without interface stack table
- **WHEN** a host is located on a switch whose `ifStackTable` is `not_available`
- **THEN** the location carries the flag `stack_unverified`

#### Scenario: Host on two access ports
- **WHEN** a host is learned on `lab-sw-01` `ge-0/0/0` in VLAN 20 and on `ge-0/0/21` in VLAN 10
- **THEN** it is `probable` with reason `multiple_access_ports` and both ports with their VLANs as candidates

#### Scenario: Same port in two VLANs
- **WHEN** a host is learned on one access port in two VLANs and nowhere else
- **THEN** it is `direct` on that port, with both VLANs

#### Scenario: Unconfirmed alternative on an access port
- **WHEN** a host is confirmed only on an access port of switch A, and switch B's latest complete walk had it on an access port, but switch B's later attempt is `no_response`
- **THEN** the location is `probable`, not `direct`, with method `host-location-candidates` and reason `unconfirmed_alternative`; switch A's port is the candidate, switch B's sighting is listed apart as unconfirmed with reason `no_response` and role `access`, and the location carries `unconfirmed_devices` naming switch B

#### Scenario: Unconfirmed sighting on an infrastructure port
- **WHEN** a host is confirmed only on an access port of switch A, and switch B's latest complete walk had it on an `infrastructure` port, but switch B's later attempt is `partial`
- **THEN** the location stays `direct` on switch A's port with reason `single_access_port`, switch B's sighting is returned as unconfirmed with reason `partial` and role `infrastructure`, and the location carries `unconfirmed_devices` naming switch B

#### Scenario: Unconfirmed device that never saw the host
- **WHEN** a host is confirmed only on an access port of switch A, and switch B, whose latest attempt is `skipped`, never stored a forwarding entry for that MAC address
- **THEN** the location stays `direct` on switch A's port, no sighting of switch B is listed, and the location carries `unconfirmed_devices` naming switch B as a coverage warning only

#### Scenario: Switch without forwarding table does not flag locations
- **WHEN** every attempt of a switch has been `not_available`, and a router's attempts have always been `not_bridge`
- **THEN** no location carries `unconfirmed_devices` naming that switch or the router, and neither device can give `unconfirmed_alternative`

#### Scenario: Forwarding table skipped by the datagram budget
- **WHEN** the only sighting of a host is on a switch whose latest attempt is `skipped` because the datagram budget ran out
- **THEN** the location is `not_located` with reason `no_confirmed_sighting`, the sighting is returned with reason `skipped` and the limit, and the location carries `unconfirmed_devices`

#### Scenario: Forwarding table cut by the row limit
- **WHEN** a sighting comes from a device whose latest attempt is `partial` with category `row_limit`, even if that walk refreshed the entry
- **THEN** the sighting is unconfirmed with reason `partial` and is not used to classify the location

#### Scenario: Entry not stale but not confirmed by the latest attempt
- **WHEN** an entry was last seen two days ago, within the stale period, and its device's latest attempt after that is `no_response`
- **THEN** the sighting is unconfirmed and not used to classify, even though it is not stale

#### Scenario: Sightings from different runs
- **WHEN** a host's confirmed sightings are an access port of switch A, confirmed by run 12, and an uplink of switch B, confirmed by run 10 because switch B was not attempted in run 12
- **THEN** the location is `direct` on switch A's port and carries `mixed_runs`

#### Scenario: Entry no longer present
- **WHEN** a later complete walk of the same table on the same device no longer has an entry
- **THEN** that entry is not a sighting and appears only in the host's history

#### Scenario: MAC address that moves to another port of the same switch
- **WHEN** a host was learned on `lab-sw-01` `ge-0/0/1`, and a later complete walk of `lab-sw-01` has it on `ge-0/0/2` with the same filtering database
- **THEN** the location is `direct` on `ge-0/0/2`, and the history shows both entries: `ge-0/0/1` not present and `ge-0/0/2` present, each with its own first and last seen

### Requirement: RF-15 Search by IP or MAC address
The system SHALL find hosts only by exact match, never by prefix or range: by an exact IPv4 or IPv6 address, or by an exact MAC address written with colons, hyphens, dots or no separator, in any case. A search by IP address SHALL return every host with an IP-MAC entry for that address, marking whether the entry is present or only in the history. A query that is neither SHALL be refused without echoing it.

#### Scenario: Search by IP address from the firewall's ARP table
- **WHEN** the IP address of a `lab-sw-01` host, taken from `srx-01`'s `ipNetToPhysicalTable`, is searched
- **THEN** the host is returned with its location on `lab-sw-01`

#### Scenario: MAC address in another format
- **WHEN** a host's MAC address is searched in the dotted form with upper-case digits
- **THEN** the same host is returned as for the colon form

#### Scenario: Invalid query
- **WHEN** the query is `not-an-address`
- **THEN** the search is refused with code `invalid_query`, and neither the answer nor any log contains the query

#### Scenario: Partial address
- **WHEN** the query is a MAC address prefix such as `02:00:00` or an IP prefix such as `10.99.0.0/24`
- **THEN** the search is refused with code `invalid_query`

#### Scenario: Address not known
- **WHEN** a valid address that no stored entry holds is searched
- **THEN** the result is empty

### Requirement: RF-17 History of a host
The system SHALL return, for a host, every stored forwarding entry and IP-MAC entry with its MAC address, present or not: device, bridge port, port and VLAN or IP address, first and last seen, presence and staleness. Forwarding entries SHALL be keyed by device, filtering database, MAC address and bridge port, so each port where a host was learned has its own entry. One entry SHALL cover the period from its first to its last observation, so a host that leaves a port and later comes back to the same port shows one period.

#### Scenario: Host that moved to another switch
- **WHEN** a host was learned on an access port of one switch, a later complete walk of that switch no longer has it, and it is now learned on another switch
- **THEN** its history lists both entries with their first and last seen times, the old one as not present

#### Scenario: Host that moved within one switch
- **WHEN** a host moves from bridge port 2 to bridge port 3 of `lab-sw-01` in the same filtering database
- **THEN** two entries are stored, one per bridge port, and after the next complete walk only the bridge port 3 entry is present

### Requirement: RF-30 Staleness of host data
Host addresses, VLANs, sightings and locations SHALL be marked stale when their newest observation is older than `NETSCANNER_STALE_AFTER`, and SHALL be shown, not deleted, because they are stale.

#### Scenario: Stale location
- **WHEN** the newest sighting of a host is 8 days old with the default stale period
- **THEN** the location is returned with the flag `stale` and its age

### Requirement: Retention of host data
The system SHALL delete end-host data older than `NETSCANNER_HOST_RETENTION`, once an hour in batches in the collector and once at the start of every discovery run, before it reads anything, logging only counts, with this exact scope:
- forwarding entries whose last seen time is older than the limit and whose MAC address is not a known MAC address of a managed device;
- IP-MAC entries of type `dynamic`, `static` or `other` whose last seen time is older than the limit and whose MAC address is not a known MAC address of a managed device;
- in evaluation snapshots of runs started before the limit, whatever their schema version, only the end-host data: every device's `fdb`, the top-level `host_locations`, the end-host entries of every device's `ip_mac`, and the unanswered candidates taken from IP-MAC entries, recording when they were removed. A snapshot of a run without a start time SHALL be dated by its end time, or else by its own creation time. A snapshot without any end-host data SHALL be left unchanged.

While the retention runs, no end-host MAC or IP address SHALL be kept longer than the retention plus one hour after it was last seen, in the tables or in snapshots.

It SHALL NOT delete IP-MAC entries of type `local`, entries holding a managed device's MAC address, the rest of a snapshot, or any device, interface, address, neighbour entry, run, query or forwarding-table attempt. The README SHALL document this scope.

#### Scenario: Old entries removed
- **WHEN** retention runs with a retention of 30 days
- **THEN** end-host forwarding and IP-MAC entries last seen more than 30 days ago are deleted, entries seen within 30 days remain, and devices, interfaces, neighbour entries, runs, queries and forwarding-table attempts are unchanged

#### Scenario: Entries of the devices themselves kept
- **WHEN** retention runs and an IP-MAC entry of type `local`, and a forwarding entry holding `lab-sw-01`'s MAC address, were last seen 40 days ago
- **THEN** both are kept

#### Scenario: Entry first seen long ago but seen recently
- **WHEN** retention runs with a retention of 30 days and an end-host entry was first seen 40 days ago and last seen today
- **THEN** it is kept

#### Scenario: Collector stopped
- **WHEN** the collector has not run for 40 days and a discovery run starts
- **THEN** the run deletes the end-host entries last seen more than 30 days ago before it reads any device, and its snapshot holds none of them

#### Scenario: End-host data removed from an old snapshot
- **WHEN** retention runs with a retention of 30 days and a snapshot belongs to a run started 31 days ago
- **THEN** the snapshot keeps its devices, interfaces, neighbours, `local` IP-MAC entries and run figures, loses its `fdb`, `host_locations` and end-host IP-MAC entries, and records when they were removed

#### Scenario: Version 1 snapshot past the retention
- **WHEN** retention runs with a retention of 30 days and a version 1 snapshot, with end-host IP-MAC entries, belongs to a run started 31 days ago
- **THEN** its end-host IP-MAC entries are removed, it keeps schema version 1 and everything else, and it records `host_data_removed_at`

#### Scenario: Default retention
- **WHEN** `NETSCANNER_HOST_RETENTION` is not set
- **THEN** the retention is 30 days

### Requirement: RNF-01 Host identifiers kept out of logs and URLs
The system SHALL NOT write any host MAC address or IP address to the logs of the collector, the API or the web server. Host searches and details SHALL carry their address in the request body, never in a URL. Validation errors SHALL name the field and the error code without the submitted value. For an end host the system SHALL store only these:
- its identifying attributes: MAC address, IP addresses, and the VLAN, filtering database, bridge port, interface and port where it was seen;
- their provenance: source device, MIB table, queries, first and last seen, and presence;
- the evidence of the inferences: snapshots of those values and of the port signals;
- the failure reasons of the translations.

It SHALL NOT store any name, vendor or traffic of a host.

#### Scenario: Logs after a lab discovery and host searches
- **WHEN** a lab discovery runs and hosts are searched and read by IP and by MAC address
- **THEN** none of the lab host MAC or IP addresses used appears in the captured logs

#### Scenario: Access log of a search
- **WHEN** a host is searched through the web port
- **THEN** the request line recorded by nginx and uvicorn is `POST /api/hosts/search`, with no address

#### Scenario: Rejected forwarding row
- **WHEN** a forwarding entry has a malformed MAC address
- **THEN** the rejection is counted in its query record without the raw value, and nothing about it is logged

### Requirement: Host settings validated
`NETSCANNER_FDB_MAX_ROWS` SHALL default to 50000 and range from 100 to 1000000 and not above `NETSCANNER_SNMP_MAX_ROWS`. `NETSCANNER_HOST_RETENTION` SHALL default to P30D, SHALL be strictly greater than `NETSCANNER_STALE_AFTER`, so that data is marked stale before it is deleted, and SHALL NOT exceed P365D. A service SHALL refuse to start with a value out of range, naming the setting without echoing the value.

#### Scenario: Row limit above the client's limit
- **WHEN** the collector starts with `NETSCANNER_FDB_MAX_ROWS` above `NETSCANNER_SNMP_MAX_ROWS`
- **THEN** it refuses to start and names `NETSCANNER_FDB_MAX_ROWS`

#### Scenario: Retention shorter than the stale period
- **WHEN** a service starts with `NETSCANNER_HOST_RETENTION=P3D` and the default stale period of 7 days
- **THEN** it refuses to start and names `NETSCANNER_HOST_RETENTION`

#### Scenario: Retention equal to the stale period
- **WHEN** a service starts with `NETSCANNER_HOST_RETENTION=P7D` and the default stale period of 7 days
- **THEN** it refuses to start and names `NETSCANNER_HOST_RETENTION` without echoing the value, because the data would be deleted as soon as it became stale


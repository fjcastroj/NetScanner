# inventory-api Specification

## Purpose

Defines the HTTP API used by the web interface for configuration, discovery
runs and the basic inventory.
## Requirements
### Requirement: Configuration endpoints
The API SHALL provide endpoints to read and save the discovery settings and to read the credential's non-secret description and replace the credential, validating all input and never returning a secret.

#### Scenario: Invalid settings
- **WHEN** settings with a malformed range, a seed outside the scope or a depth out of range are sent
- **THEN** the API answers 422 with the field and reason, without echoing secret values

### Requirement: Run endpoints
The API SHALL provide endpoints to start a discovery run, list runs, and read one run with its status, timing, progress counts computed from stored records and, when finished, its report. The run list SHALL return discovery and rediscovery runs unless a kind is requested, and SHALL return polling runs only when the kind `polling` is requested.

#### Scenario: Following a run
- **WHEN** the client reads a running run
- **THEN** it receives the status and the counts of devices reached, candidates skipped per reason and queries sent so far

#### Scenario: Run list with polling cycles
- **WHEN** the run list is requested without a kind after one discovery run and twenty polling cycles
- **THEN** it returns the discovery run only, and requesting the kind `polling` returns the twenty cycles

### Requirement: RF-11 Inventory endpoints
The API SHALL provide a device list with name, management address, vendor, model, software version, interface count and first and last seen, and a device detail with its attribute groups, addresses and interfaces, each value with its origin, method, source, age and staleness.

#### Scenario: Device list
- **WHEN** the device list is requested after the lab run
- **THEN** it returns the four lab devices with their summary fields and staleness

#### Scenario: Inferred value in the detail
- **WHEN** the detail of `srx-01` is requested
- **THEN** its model is returned as inferred with its method and its evidence fragments, and its interfaces as observed with their source table and age

### Requirement: Status reports authentication
The status endpoint SHALL report that authentication is enabled and whether an administrator account exists, and SHALL NOT reveal the user name or any session detail.

#### Scenario: Status without session
- **WHEN** the status endpoint is read without a session
- **THEN** it answers 200 with `authentication: true` and whether an administrator exists, and nothing else about the account

### Requirement: RF-07 Monitoring endpoints
The API SHALL provide endpoints to select and deselect an interface for monitoring, to list the monitored interfaces with their latest values, and to read the rate series of one interface over a range no longer than the retention period, with every rate carrying its origin, method, flags and sources, and every gap its reason.

#### Scenario: Selecting an unknown interface
- **WHEN** monitoring is requested for an interface that does not exist
- **THEN** the API answers 404

#### Scenario: Selecting above the ceiling
- **WHEN** an interface is selected while the ceiling is reached
- **THEN** the API answers 422 with the reason `monitor_limit`

#### Scenario: Repeating the same monitoring state
- **WHEN** an interface is selected twice, or deselected while already unselected
- **THEN** the API answers 200 without opening another period, resetting the counter width or changing the ended period

#### Scenario: Two requests for the final slot
- **WHEN** two concurrent requests select different interfaces with only one slot left
- **THEN** only one selection is stored and the other request answers 422 with `monitor_limit`

#### Scenario: Monitored interface list
- **WHEN** the list is requested after two cycles over interface 3 of `lab-sw-01`
- **THEN** it returns that interface with its device, names, speed, counter width, latest sample time and age, status `current`, and latest rates with origin and flags, together with the number of consecutive overrun cycles and the maximum number of monitored interfaces

#### Scenario: Latest pair is a gap, or there is no pair yet
- **WHEN** the latest pair of samples of a monitored interface is a gap, or the interface has a single sample in its active selection
- **THEN** the list gives no latest rates and, for the gap, its reason in `latest_rate_gap`; with a single sample both are empty and the status is `current`

#### Scenario: Latest sample too old
- **WHEN** the latest sample of a monitored interface is older than three polling intervals
- **THEN** its status is `not_current`

#### Scenario: No sample in the active period
- **WHEN** a monitored interface has no sample for its active selection
- **THEN** its status is `no_sample`, even if an earlier selection has retained samples

#### Scenario: Rate series
- **WHEN** the series of an interface of `lab-sw-02` is requested
- **THEN** each point holds its interval, traffic rates, error and discard increments and rates per second, origin, method and flags, the 32-bit points at 1 Gbit/s are inferred with the flag `unreliable`, and the gaps state their reasons

#### Scenario: Series in pages
- **WHEN** a range holds more points than the page limit
- **THEN** the response returns one page and a cursor for the next one, and following the cursors returns every point of the range exactly once

#### Scenario: Pair crosses a range or page boundary
- **WHEN** a point's final sample is in the range and its preceding sample is before the range or on a previous page
- **THEN** the point is returned once, on the page containing its final sample

#### Scenario: Invalid cursor or date-time without a time zone
- **WHEN** the cursor is invalid or modified, or either bound lacks a time zone
- **THEN** the API answers 422 naming the invalid field

#### Scenario: Range too long
- **WHEN** a series is requested for a range longer than the retention period
- **THEN** the API answers 422 naming the field

#### Scenario: Monitoring routes need a session
- **WHEN** any monitoring route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers every new route

### Requirement: RF-11 Neighbour endpoint
The API SHALL provide a read-only route `GET /api/devices/{device_id}/neighbors` that returns the neighbour entries of one device, as the device-neighbors capability defines them: each entry with its fields and provenance, its local port, its decoded capabilities, its match with the inventory or its candidacy result, and the state of the device's neighbour tables. The route SHALL require an administrator session, SHALL send no SNMP query, and SHALL leave the device detail response unchanged.

#### Scenario: Neighbours of a lab device
- **WHEN** the neighbours of `lab-sw-01` are requested after the lab run
- **THEN** the API answers 200 with its six LLDP entries, `srx-01`, `lab-sw-02` and `lab-sw-03` linked with their device identifiers and names, and the others with their candidacy result

#### Scenario: Unknown device
- **WHEN** the neighbours of a device identifier that does not exist are requested
- **THEN** the API answers 404 with the same message as the device detail

#### Scenario: Device without neighbours
- **WHEN** the neighbours of `srx-01` are requested
- **THEN** the API answers 200 with an empty list and the state of its neighbour tables

#### Scenario: Neighbour route needs a session
- **WHEN** the route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers it

#### Scenario: Linked device in the response
- **WHEN** an entry is linked to a device
- **THEN** the response gives the device's identifier and name, the origin `inferred`, each supporting method with its version, and the evidence, so that the interface can link to the device without another request

### Requirement: RF-19 RF-21 Topology endpoint
The API SHALL provide a read-only route `GET /api/topology` that returns the topology as the topology-view capability defines it: nodes, links and groups as plain data with their provenance, plus the counts and the element ceiling. The route SHALL require an administrator session and SHALL send no SNMP query. When the number of nodes plus links would exceed `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` (5000 by default, between 100 and 50000), the API SHALL answer 422 with the reason `topology_limit`, the element count and the ceiling, and no partial topology.

#### Scenario: Topology of the lab
- **WHEN** the topology is requested after the lab run
- **THEN** the API answers 200 with the four managed nodes, the unmanaged nodes, the phone group of `lab-sw-03`, the confirmed link between `lab-sw-01` and `lab-sw-03`, and the one-sided links

#### Scenario: Above the ceiling
- **WHEN** the topology has more elements than the ceiling
- **THEN** the API answers 422 with the reason `topology_limit`, the count and the ceiling, without nodes or links

#### Scenario: Topology route needs a session
- **WHEN** the route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers it

#### Scenario: Invalid ceiling
- **WHEN** `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` is outside 100 to 50000
- **THEN** the API does not start and names the setting, without echoing other values

### Requirement: RF-26 RF-27 Traffic endpoints
The API SHALL provide read-only routes, behind the administrator session and covered by the route enumeration test:
- `GET /api/traffic/interfaces`: inbound and outbound bytes and bit rates per device interface and source over a range, with the counter-sample rates beside them, every value with its source, origin, method, parts with their basis, sample or flow count and sampling rates, and per interval for a chart, each interval with its provisional flag;
- `GET /api/traffic/top`: the top senders, receivers or protocols over a range, optionally for one device, per source, with the "other" bucket;
- `GET /api/traffic/deviations`: the deviations over a range, per source, with their evidence;
- `GET /api/traffic/status`: accepted datagrams per agent or exporter with its attribution, drops per reason, protocol and port, the NetFlow port assignments with their resolution state and mismatches, and per NetFlow exporter the lost flows, out-of-order datagrams, restarts and clock offset, per interval.

Every device entry SHALL carry its attribution method and origin. Fields present before this change SHALL keep their names and meaning; new fields are only added. A range SHALL have both bounds with a time zone and SHALL NOT be longer than the retention period; otherwise the API SHALL answer 422 naming the field. The routes SHALL send no SNMP query and nothing to the network.

#### Scenario: Interface usage of the lab
- **WHEN** the interface usage of the last 30 minutes is requested after the generator sent for two intervals
- **THEN** `lab-sw-01`'s interfaces in the generator's pattern have estimates marked `inferred` with method `sflow-sample-scaling`, their sample counts and sampling rates, and the counter-sample rates marked `observed`

#### Scenario: NetFlow interface usage of the lab
- **WHEN** the interface usage is requested after the NetFlow generator sent for three intervals
- **THEN** `srx-01`'s interfaces have values with source `netflow`, their counted and apportioned parts with origins and methods, the attribution `netflow-port-assignment` marked `inferred`, and the recent intervals marked provisional

#### Scenario: Top senders
- **WHEN** the top senders of the same range are requested
- **THEN** they come in decreasing order of estimated bytes with their sample counts, and "other" holds the rest

#### Scenario: Deviation in the lab
- **WHEN** the deviations of a range that includes the generator's spike are requested
- **THEN** the spiking sender is reported with the factor, the mean and the baseline intervals

#### Scenario: NetFlow status
- **WHEN** the receiver status is read after the NetFlow generator withheld one datagram and datagrams arrived on an unassigned port
- **THEN** it shows the assignment of port 2055 as `resolved` to `srx-01`, the lost flows of `srx-01`, and `unknown_exporter` drops on the unassigned port, without any address of the dropped datagrams

#### Scenario: Existing fields kept
- **WHEN** the API responses for the sFlow lab data are compared with those recorded before this change
- **THEN** every field present before has the same name and value

#### Scenario: Range too long or without time zone
- **WHEN** a range is longer than the retention period or a bound lacks a time zone
- **THEN** the API answers 422 naming the field

#### Scenario: Traffic routes need a session
- **WHEN** any traffic route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers every new route

### Requirement: RF-14 RF-15 Host endpoints
The API SHALL provide `POST /api/hosts/search`, with an optional exact IP or MAC address query and paging in the body, returning each host's MAC address, current and past IP addresses, VLANs, location kind with its candidate ports, first and last observation and stale flags; and `POST /api/hosts/detail`, with a MAC address in the body, returning the location with kind, origin, method, reason, flags and evidence, the confirmed sightings with their port roles and confirming run, the unconfirmed sightings with their reason, the IP-MAC entries with their provenance, and the history. Without a query, the search SHALL list every host, most recently seen first. Both routes SHALL require a session and SHALL be answered with `no-store`.

#### Scenario: Search by IP address
- **WHEN** an authenticated client posts the IP address of a `lab-sw-01` host to `/api/hosts/search`
- **THEN** the answer holds that host with location kind `direct`, origin `inferred`, and its IP address with origin `observed`

#### Scenario: Detail of a probable host
- **WHEN** an authenticated client posts the MAC address of the host learned on two `lab-sw-01` access ports to `/api/hosts/detail`
- **THEN** the answer has kind `probable`, method `host-location-candidates`, reason `multiple_access_ports`, both ports in the evidence with their VLANs, entries and times, and the role of each port with its signals

#### Scenario: Detail with an unconfirmed device
- **WHEN** the detail of a host is requested and one of its switches' latest attempt is `no_response`
- **THEN** that switch's sighting is returned among the unconfirmed sightings with reason `no_response`, and the location's flags include `unconfirmed_devices` with that switch

#### Scenario: Unknown MAC address
- **WHEN** the detail of a valid MAC address that no stored entry holds is requested
- **THEN** the answer is 404

#### Scenario: Invalid query
- **WHEN** the search query is neither an IP address nor a MAC address
- **THEN** the answer is 422 with code `invalid_query` and does not contain the query

#### Scenario: Internal error
- **WHEN** a host route fails with a database error whose message, parameters and detail hold an end host's MAC and IP addresses
- **THEN** the answer is a generic 500, the log holds only the error type, its category and the route, and the next valid request works

#### Scenario: Without a session
- **WHEN** a client without a session posts to `/api/hosts/search`
- **THEN** the answer is 401 and no host data is returned

### Requirement: RF-22 Hosts of a device
The API SHALL provide `GET /api/devices/{id}/hosts`, returning each port of the device with a present forwarding entry, after the `ifStackTable` translation, including a port that only sees managed MAC addresses, with its role, method and evidence, its number of present entries, the number of end hosts on it (0 when none) and its hosts (MAC address, location kind and IP addresses), together with the device's latest forwarding-table attempt (status, detail and run) and the latest query on that device of `dot1dBasePortTable`, `ifStackTable`, `dot1qTpFdbTable`, `dot1dTpFdbTable` and `dot1qVlanCurrentTable`: its outcome, indicator, time and run, or that it was never queried.

#### Scenario: Access switch in the lab
- **WHEN** the hosts of `lab-sw-01` are read after the lab run
- **THEN** `ge-0/0/1` is returned as `access` with its two hosts (one in VLAN 10, one in VLAN 20) and a count of 2, `ge-0/0/23` (not `ge-0/0/23.0`) as `infrastructure`, and `ifStackTable` and `dot1qTpFdbTable` with outcome `ok`

#### Scenario: Port that only sees managed devices
- **WHEN** the hosts of a lab switch are read and one of its ports only learned MAC addresses of managed devices
- **THEN** that port is returned with its role, method and evidence, its number of entries and a host count of 0

#### Scenario: Switch without Q-BRIDGE-MIB
- **WHEN** the hosts of `lab-sw-02` are read
- **THEN** `dot1qTpFdbTable` and `ifStackTable` are returned with outcome `empty` (snmpsim answers `noSuchInstance` for a table it does not hold) and `dot1dTpFdbTable` with outcome `ok`

#### Scenario: Forwarding table that did not answer
- **WHEN** the latest `dot1qTpFdbTable` query of a switch had no response and an earlier one stored entries
- **THEN** those entries' hosts are still returned with their last seen times, and the table is returned with outcome `no_response`

#### Scenario: Device without forwarding tables
- **WHEN** the hosts of `lab-sw-03` are read
- **THEN** the list is empty and both forwarding tables are returned with outcome `empty`, as snmpsim classifies them

#### Scenario: Device never collected
- **WHEN** a device has no query of these tables
- **THEN** each table is returned as never queried


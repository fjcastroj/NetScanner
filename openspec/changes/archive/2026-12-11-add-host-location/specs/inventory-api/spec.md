## ADDED Requirements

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

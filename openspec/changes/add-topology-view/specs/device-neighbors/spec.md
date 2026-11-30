## MODIFIED Requirements

### Requirement: RF-05 RF-29 Neighbour entries of a device
The system SHALL read, for one device, every LLDP and CDP neighbour entry it reported, stale ones included, without sending any SNMP query. Each entry SHALL carry its protocol, local port number, remote chassis identifier and subtype, remote port identifier and subtype, remote port description, remote system name and description, advertised capabilities and advertised management addresses, each group with its origin, method, source table, query, run, first and last seen times, age, staleness and presence.

#### Scenario: Neighbours of lab-sw-01
- **WHEN** the neighbours of `lab-sw-01` are read after the lab run
- **THEN** six LLDP entries are returned, for `lab-sw-02`, `lab-ap-01`, `srx-01`, `lab-ph-01`, `lab-cam-01` and `lab-sw-03`, each with its fields, its source `LLDP-MIB::lldpRemTable`, its query and run identifiers, first and last seen times, staleness and presence

#### Scenario: Stale neighbour
- **WHEN** a neighbour entry was last confirmed longer ago than the staleness period
- **THEN** it is still returned, marked as stale, with its last seen time

#### Scenario: Neighbour missing from the latest complete query
- **WHEN** a neighbour entry was not returned by the latest complete `lldpRemTable` query of its device
- **THEN** it is returned with presence `absent`, not removed

#### Scenario: Reading sends no query
- **WHEN** the neighbours of any device are read
- **THEN** no SNMP datagram is sent and no query or run is recorded

# device-neighbors Specification

## Purpose

Defines how the LLDP and CDP neighbours of a device are read from stored
data, without any SNMP query: their local port, decoded capabilities, an
inferred match with the inventory or the result of their candidacy, and the
state of the neighbour tables.
## Requirements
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

### Requirement: Local port of a neighbour
Each neighbour entry SHALL report its local port as the mapped inventory interface (its identifier, `ifIndex` and name) with the mapping's origin, method and verification times, or as unmapped with the stored mapping failure reason, or as not evaluated when no mapping was ever attempted.

#### Scenario: Port mapped by name
- **WHEN** the entry of `lab-sw-01` towards `lab-sw-02` is read
- **THEN** its local port is the interface `ge-0/0/24`, mapped as observed by the interface name method, with both source queries

#### Scenario: Port that could not be mapped
- **WHEN** an entry's local port matched no rule
- **THEN** it is returned without an interface and with the failure reason `no-rule-matched`

#### Scenario: CDP port without interface
- **WHEN** a CDP entry names a local `ifIndex` that no stored interface has
- **THEN** it is returned without an interface and with the failure reason `no-interface-with-ifindex`

#### Scenario: Mapping never evaluated
- **WHEN** an LLDP entry was stored but `lldpLocPortTable` did not answer, so the mapping was never attempted
- **THEN** the local port is returned as not evaluated, with its local port number, and not as unmapped

### Requirement: RNF-08 Decoded capabilities
The system SHALL return each neighbour's capabilities both as the stored raw value and decoded into names, using the LLDP `LldpSystemCapabilitiesMap` bit definition for LLDP entries and the CDP capability bits for CDP entries, the CDP rule kept in the CDP module. The decoding SHALL be reported as observed, and a bit with no defined name SHALL be returned by its position, never guessed.

#### Scenario: LLDP bridge
- **WHEN** the entry towards `lab-sw-02` with capabilities `20` is read
- **THEN** its decoded capabilities are `bridge`

#### Scenario: CDP router and switch
- **WHEN** a CDP entry with capabilities `00000009` is read
- **THEN** its decoded capabilities are `router` and `switch`

#### Scenario: Undefined bit
- **WHEN** an entry's capabilities set a bit with no name in the protocol's definition
- **THEN** that bit is returned by its position, and the other bits by their names

### Requirement: RF-28 Match with the inventory
The system SHALL compute, when reading, whether a neighbour entry corresponds to an inventoried device, using three methods: `neighbor-chassis-id` (an LLDP entry's remote chassis subtype and identifier equal the chassis subtype and identifier stored for a device), `neighbor-management-address` (an advertised management address equals a stored address of a device, from either source), and `neighbor-chassis-address` (an LLDP entry's remote chassis identifier has subtype networkAddress, was decoded as an IPv4 or IPv6 address, and equals a stored address of a device, from either source). A match SHALL always be returned as inferred, with the name and version of every method that supports it and evidence that identifies the records used and the values compared. When the methods point to different devices, the system SHALL return a conflict with every candidate device and its evidence, and SHALL NOT link the entry. The match SHALL NOT be stored, and computing it SHALL NOT change any stored record.

#### Scenario: Linked by chassis identifier and address
- **WHEN** the entry of `lab-sw-01` towards `srx-01` is read
- **THEN** it is linked to `srx-01` as inferred, supported by `neighbor-chassis-id` with the identifier `02:00:00:00:00:16` and by `neighbor-management-address` with 10.99.0.13, each with a reference to the record it compared

#### Scenario: Linked by address only
- **WHEN** the entry of `lab-sw-01` towards `lab-sw-02`, a device that reports no chassis identifier, is read
- **THEN** it is linked to `lab-sw-02` as inferred, supported only by `neighbor-management-address` with 10.99.0.3

#### Scenario: Linked by a network-address chassis identifier
- **WHEN** an entry advertises no management address and its chassis identifier, of subtype networkAddress, is `10.99.0.42`, a stored address of a device
- **THEN** it is linked to that device as inferred, supported by `neighbor-chassis-address` with the address and a reference to the address record

#### Scenario: Network-address chassis that is not an address
- **WHEN** an entry's chassis identifier has subtype networkAddress but was stored as hexadecimal, because its family or length did not fit
- **THEN** `neighbor-chassis-address` is not applied

#### Scenario: Methods disagree
- **WHEN** an entry's chassis identifier equals the one stored for one device and its management address is stored for another device
- **THEN** the entry is returned with a conflict that lists both devices with their evidence, and it is not linked to either

#### Scenario: CDP device identifier
- **WHEN** a CDP entry's device identifier equals the name or chassis identifier of a stored device and none of its addresses is known
- **THEN** the entry is not linked, because CDP device identifiers are not compared

#### Scenario: Match follows the inventory
- **WHEN** a device whose address a neighbour advertises is discovered after the neighbour entry was stored
- **THEN** the next read links the entry to that device, and the neighbour entry itself is unchanged

### Requirement: RF-05 Candidacy result of an unlinked neighbour
For a neighbour entry not linked to any device, the system SHALL return, for each advertised management address, the latest discovery or rediscovery run that recorded that address as a candidate and the result recorded there: the device it led to, its skip reason, or `unresolved` when the run ended or stopped before giving one; together with how it was reached and from which device. When no run recorded any of its addresses, the system SHALL return one reason: `no_management_address` when a complete query confirmed that none is advertised, `management_addresses_unknown` when the addresses were never retrieved, or `not_recorded` when addresses were advertised but no run recorded them.

#### Scenario: Address outside the allowed ranges
- **WHEN** the entry of `lab-sw-01` towards `lab-ap-01` is read after the lab run
- **THEN** it is not linked, and 203.0.113.10 is returned with the lab run and the reason `out_of_scope`

#### Scenario: Address that did not answer
- **WHEN** the entry of `lab-sw-01` towards `lab-ph-01` is read after a run with maximum depth 1 in which 10.99.0.9 is not a seed
- **THEN** it is not linked, and 10.99.0.9 is returned with that run, reached through LLDP from `lab-sw-01` at depth 1, and the reason `no_response`

#### Scenario: Address recorded as a seed
- **WHEN** the same entry is read after the end-to-end lab run, where 10.99.0.9 is a seed
- **THEN** 10.99.0.9 is returned with the reason `no_response` and reached as a seed, because the run recorded the address once, at its first appearance

#### Scenario: SNMPv3 credential rejected
- **WHEN** the latest run that recorded an advertised address recorded it as `auth_failed`
- **THEN** that address is returned with the reason `auth_failed`

#### Scenario: Latest run wins
- **WHEN** an address was `max_depth` in an earlier run and `no_response` in a later one
- **THEN** it is returned with the later run and `no_response`

#### Scenario: Run interrupted before the result
- **WHEN** the latest run that recorded an address was interrupted before querying it
- **THEN** the address is returned with that run, its status and the result `unresolved`

#### Scenario: No management address advertised
- **WHEN** the entry of `lab-sw-01` towards `lab-cam-01` is read after the lab run
- **THEN** it is not linked and is returned as never a candidate with the reason `no_management_address`

#### Scenario: Addresses never retrieved
- **WHEN** an LLDP entry's `lldpRemManAddrTable` query had no response, or ended as partial before reaching the entry
- **THEN** the entry is returned as never a candidate with the reason `management_addresses_unknown`, not `no_management_address`

#### Scenario: Addresses advertised but not recorded
- **WHEN** an entry advertises an address and no run has a record of it, as when the run's candidate limit was reached
- **THEN** the entry is returned as never a candidate with the reason `not_recorded`

### Requirement: RF-06 State of the neighbour tables
The neighbours of a device SHALL be returned together with the latest query on that device of `LLDP-MIB::lldpRemTable`, `LLDP-MIB::lldpRemManAddrTable` and `CISCO-CDP-MIB::cdpCacheTable`: its outcome, indicator, time and run, or that it was never queried, so that a device without neighbours can be told apart from one whose tables did not answer or are not supported.

#### Scenario: Supported table without entries
- **WHEN** the neighbours of `srx-01` are read after the lab run
- **THEN** the list is empty and the latest `lldpRemTable` query is returned with outcome `empty`

#### Scenario: Table not supported
- **WHEN** a device answered `noSuchObject` to the probe of `lldpRemTable`, as the scripted agent does
- **THEN** the list holds no LLDP entry and the latest `lldpRemTable` query is returned with outcome `not_available`

#### Scenario: Table that did not answer
- **WHEN** the latest `cdpCacheTable` query of a device had no response, and an earlier one stored CDP entries
- **THEN** those entries are still returned with their own last seen times, and the latest `cdpCacheTable` query is returned with outcome `no_response`

#### Scenario: Device never collected
- **WHEN** a device has no query of a neighbour table
- **THEN** that table is returned as never queried


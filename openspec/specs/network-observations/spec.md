# network-observations Specification

## Purpose

Stores what the collector observes on network devices during iteration 1:
devices and how their identity is resolved, their addresses, interfaces,
LLDP and CDP neighbour entries and IP-MAC entries, following the provenance
rules.
## Requirements
### Requirement: Identifiers stored as observed
The system SHALL store the LLDP chassis identifier and its subtype, the `sysObjectID` and the enterprise number it contains as observed values of the device that reported them.

#### Scenario: Chassis identifier reported
- **WHEN** a device reports `lldpLocChassisIdSubtype` and `lldpLocChassisId`
- **THEN** both are stored as observed attributes of that device with their query

### Requirement: Identity resolution
The decision that several observations belong to the same device SHALL be stored as an identity resolution with its method (chassis identifier or address), evidence and status, because no standard guarantees that chassis identifiers are stable and unique. A stored chassis identifier that contains U+FFFD was decoded by the rule replaced in fix-lldp-binary-identifiers, and SHALL be treated as not reported when the device reports its chassis again, so that the device is matched by its known address and its chassis identifier is replaced.

#### Scenario: Same chassis identifier through another address
- **WHEN** a device answers on an address not yet associated with any device and reports a chassis identifier already stored for an existing device
- **THEN** the observations are attached to the existing device, and the resolution records the method `chassis-id`, the identifier and both addresses as evidence

#### Scenario: Device without LLDP
- **WHEN** a device does not report a chassis identifier
- **THEN** it is matched by its known addresses and the resolution records the method `address`

#### Scenario: Conflicting identity
- **WHEN** an address associated with one device is reported by a device with a different chassis identifier, or two devices report the same chassis identifier with incompatible data
- **THEN** the devices are not merged, both are kept, and the conflict is recorded with its evidence for review

#### Scenario: Chassis identifier stored by the old decoding
- **WHEN** a device whose stored chassis identifier contains U+FFFD answers again on its known address and reports its chassis identifier, now decoded correctly
- **THEN** it is the same device, its chassis identifier is replaced by the new value, no device is created and no identity conflict is recorded

### Requirement: RF-03 Device attributes
The system SHALL store for each device the name, description, object identifier and uptime from the system group, and the model and software version when available, each group with its provenance.

#### Scenario: Model from a standard table
- **WHEN** the model is read from `ENTITY-MIB::entPhysicalModelName`
- **THEN** it is stored as observed

#### Scenario: Model only in free text
- **WHEN** the model can only be extracted from `sysDescr`
- **THEN** it is stored as inferred with method and evidence made of the matched fragments

#### Scenario: Observed model takes precedence
- **WHEN** the model and version have been read from ENTITY-MIB and a later `sysDescr` would give an inferred model and version
- **THEN** the model group is left unchanged, with its values, times, last query and last complete query, and it becomes stale normally once the staleness period has passed

#### Scenario: Precedence decided per field
- **WHEN** a partial ENTITY-MIB query gave the model as observed but not the version, which was inferred from `sysDescr`, and a newer `sysDescr` gives another model and version
- **THEN** the inferred version is updated, and the observed model keeps its value, its observed provenance and its original age

### Requirement: Vendor name inferred from the enterprise number
The system SHALL store the vendor name derived from the enterprise number as inferred, with the registry method, because the enterprise number identifies the organisation that owns the agent's object identifier, not necessarily the manufacturer of the hardware.

#### Scenario: Known enterprise number
- **WHEN** the enterprise number is in the vendor registry
- **THEN** the vendor name is stored as inferred with the method `enterprise-registry` and the enterprise number as evidence

#### Scenario: Object identifier outside the product branch
- **WHEN** a device's `sysObjectID` is in a known enterprise but outside its product branch, such as `srx-01`'s `1.3.6.1.4.1.2636.99999.1`
- **THEN** the vendor name (Juniper) is stored as inferred with the method `enterprise-registry`, exactly as for a product object identifier, because only the enterprise number is read

#### Scenario: Generic agent
- **WHEN** the enterprise number belongs to a generic SNMP agent such as Net-SNMP
- **THEN** no hardware vendor is inferred and the vendor is stored as unknown together with the enterprise number

#### Scenario: Unknown enterprise number
- **WHEN** the enterprise number is not in the registry
- **THEN** the vendor is stored as unknown together with the enterprise number, not guessed

### Requirement: Device addresses
The system SHALL store each address of a device with the interface it belongs to when known and its source, which is either the device's own address table or a successful management connection to that address.

#### Scenario: Addresses from the device's own table
- **WHEN** a device's IP address table lists 10.99.0.11 on interface 3 and 10.99.0.65 on interface 7
- **THEN** both addresses are stored for the device with their interfaces and the address table as source

#### Scenario: Address advertised by a neighbour
- **WHEN** another device advertises 10.99.0.12 as the management address of a neighbour
- **THEN** that address is stored only in the neighbour entry, not as an address of any device, until a device answers on it

### Requirement: RF-04 Interfaces
The system SHALL store each interface of a device, identified by its `ifIndex`, with name, alias, description, type, speed, physical address, administrative status, operational status and last change, keeping the provenance of `ifTable` and `ifXTable` fields separately.

#### Scenario: Device without ifXTable
- **WHEN** `IF-MIB::ifXTable` is not available on a device
- **THEN** the interfaces are stored with the `ifTable` fields and their provenance, and the `ifXTable` fields are empty with no provenance

#### Scenario: Speed above 4 Gbit/s
- **WHEN** `ifSpeed` is at its maximum value and `ifHighSpeed` is available
- **THEN** the stored speed comes from `ifHighSpeed` converted to bits per second, recorded as an observed derivation with both sources

### Requirement: Neighbour entries
The system SHALL store each LLDP or CDP neighbour entry reported by a device as observed, with protocol, local port, remote chassis and port identifiers with their subtypes, remote system name and description, remote port description and capabilities, and the advertised management addresses as a separate group. The remote system description of an LLDP entry SHALL come from `lldpRemSysDesc` of the same `lldpRemTable` query; CDP has no such column and leaves it unknown. LLDP management addresses SHALL come from `lldpRemManAddrTable`, and CDP management addresses from the address columns of the same `cdpCacheTable` query that gave the entry, with no further query. The absence of management addresses SHALL be recorded as a confirmed absence only when a complete query confirms that the entry advertises none; otherwise the addresses not retrieved SHALL stay unknown.

#### Scenario: Neighbour seen from one side only
- **WHEN** lab-sw-01 reports lab-sw-02 as a neighbour but lab-sw-02 does not report lab-sw-01
- **THEN** the entry reported by lab-sw-01 is stored as observed

#### Scenario: Management address outside the allowed ranges
- **WHEN** a neighbour entry advertises a management address outside the allowed ranges
- **THEN** the entry and the address are stored; storing never triggers a query

#### Scenario: Management addresses from their own table
- **WHEN** the management addresses come from `lldpRemManAddrTable` and the entry from `lldpRemTable`
- **THEN** each group records its own query and times

#### Scenario: LLDP entry without management address
- **WHEN** a complete `lldpRemManAddrTable` query, with outcome `ok` or `empty` and no rejected rows, has no row for an entry that the `lldpRemTable` query of the same run confirmed
- **THEN** the entry's management addresses are recorded as a confirmed absence, with the `lldpRemManAddrTable` query as their source

#### Scenario: Management address table not answered
- **WHEN** the `lldpRemManAddrTable` query has no response or ends with an error
- **THEN** no management address group is created or changed, and entries never retrieved keep their addresses unknown

#### Scenario: Management address table not supported
- **WHEN** the `lldpRemManAddrTable` query is `not_available`
- **THEN** no management address group is created or changed

#### Scenario: Partial management address table
- **WHEN** the `lldpRemManAddrTable` query is partial
- **THEN** the entries with rows get their addresses, and no entry is stored as advertising no address

#### Scenario: Entry of an earlier run
- **WHEN** a complete `lldpRemManAddrTable` query has no row for an entry that the `lldpRemTable` query of the same run did not confirm
- **THEN** that entry's management addresses are not changed

#### Scenario: CDP management address
- **WHEN** a `cdpCacheTable` row has address type IP and a four-octet address, 192.0.2.20
- **THEN** the entry is stored with the management addresses [192.0.2.20], with the `cdpCacheTable` query as their source and origin observed

#### Scenario: CDP entry without address
- **WHEN** a complete `cdpCacheTable` query returns a row with no address columns
- **THEN** the entry is stored with its management addresses as a confirmed absence

#### Scenario: CDP address of another type
- **WHEN** a `cdpCacheTable` row has an address type other than IP, or an address that is not four octets
- **THEN** the entry's management addresses stay unknown, and the address is neither stored nor used as a candidate

#### Scenario: CDP cache not answered
- **WHEN** the `cdpCacheTable` query has no response, is `not_available` or is `empty`
- **THEN** no CDP entry or management address group is created or changed

#### Scenario: Remote system description
- **WHEN** `lab-sw-01`'s `lldpRemTable` is stored after the lab run
- **THEN** the entry of `lab-cam-01` holds the remote system description `lab-cam-01, synthetic lab device` from `lldpRemSysDesc`, in the `entry` group with the same query as the other remote fields

#### Scenario: Entry stored before the description was kept
- **WHEN** an entry stored before migration 0007 is read after it
- **THEN** its remote system description is reported as unknown (never retrieved), not as absent, until the next `lldpRemTable` query of its device

### Requirement: Local port mapping
The system SHALL store the mapping of a neighbour entry's local port to an interface as its own group, with origin, method, sources or evidence, its own first and last verification times, and the reason when no mapping is possible.

#### Scenario: Mapped by the interface name
- **WHEN** the local port identifier has the interface name subtype and matches the `ifName` of one interface
- **THEN** the mapping is stored as observed with its method and both source queries

#### Scenario: Port that cannot be mapped
- **WHEN** no rule can map the local port to an interface
- **THEN** the entry is stored without a local interface and with the reason the mapping failed

### Requirement: IP-MAC entries
The system SHALL store each IP-MAC entry with the reporting device, the interface, the IP address, the MAC address, the entry type and the table it came from, and SHALL NOT store entries that the device marks as invalid.

#### Scenario: Entry from the current table
- **WHEN** an entry is read from `IP-MIB::ipNetToPhysicalTable`
- **THEN** it is stored with that table as source, for IPv4 and IPv6 addresses alike

#### Scenario: Entry from the deprecated table
- **WHEN** a device only provides `IP-MIB::ipNetToMediaTable`
- **THEN** the entry is stored with that table as source

#### Scenario: Invalid entry
- **WHEN** an entry has type invalid
- **THEN** it is not stored

### Requirement: RNF-04 Validation of stored values
The persistence layer SHALL reject malformed values, such as invalid addresses or MAC addresses, out-of-range indexes and oversized strings, record each rejection and continue storing the rest of the batch.

#### Scenario: One bad row in a batch
- **WHEN** a batch of 100 interface rows contains one row with an invalid physical address
- **THEN** 99 rows are stored, the bad row is rejected, the rejection is counted in the query record without storing the raw value, and that query is not used to declare any interface absent

### Requirement: RF-11 RNF-08 Juniper model from the captured sysDescr format
The system SHALL infer a Juniper device's model and software version from `sysDescr` with a vendor rule in its own module only when the `sysObjectID` is in the Juniper enterprise (2636), ENTITY-MIB gave no model and the generic `model`/`version` pattern found nothing. The rule SHALL match only the format observed in the `srx-01` capture (`<model> internet router, kernel JUNOS <version>`), SHALL store model and version as inferred with its own method name and only the matched fragments as evidence, never the whole `sysDescr`, and SHALL infer nothing for any other format. No such rule SHALL exist for a vendor without a verified capture.

#### Scenario: srx-01
- **WHEN** `srx-01`, whose `sysDescr` has no `model` keyword and which has no ENTITY-MIB, is discovered
- **THEN** its synthetic model `lab00` and version `0.0R0.0` are stored as inferred with the method `juniper-sysdescr-pattern`, and the evidence holds the two matched fragments only

#### Scenario: Juniper sysDescr in another format
- **WHEN** a device in the Juniper enterprise has a `sysDescr` in another format, such as `lab-sw-01`'s synthetic one
- **THEN** no model is inferred

#### Scenario: Captured format under another enterprise
- **WHEN** a device whose `sysObjectID` is outside the Juniper enterprise has a `sysDescr` in the captured format
- **THEN** no model is inferred

#### Scenario: Generic pattern first
- **WHEN** a Juniper `sysDescr` contains a `model <x>` fragment
- **THEN** the generic method `sysdescr-model-pattern` is used and the Juniper rule is not applied

### Requirement: RF-28 RNF-04 Decoding of identifiers and text values
The system SHALL decode LLDP chassis and port identifiers by their subtype: networkAddress (chassis subtype 5, port subtype 4) as an IPv4 address when the first octet is 1 and four octets follow, or an IPv6 address when it is 2 and sixteen octets follow; macAddress (chassis subtype 4, port subtype 3) in colon notation when it has six octets; and every other subtype, and any identifier that does not fit its subtype, with the text rule. The text rule SHALL apply to every octet string stored as text from LLDP, CDP, the system group, the interface tables and ENTITY-MIB: after dropping trailing NUL octets, valid UTF-8 whose characters are all printable, or tab, carriage return or line feed, is stored as text, and anything else is stored as lowercase hexadecimal octets separated by colons. No stored value SHALL contain the replacement character U+FFFD.

#### Scenario: IPv4 network-address chassis
- **WHEN** a neighbour reports chassis id subtype 5 with the octets `01 0a 63 00 09`
- **THEN** the chassis id is stored as `10.99.0.9`

#### Scenario: IPv6 network-address port
- **WHEN** a neighbour reports port id subtype 4 with family 2 followed by the sixteen octets of `2001:db8::9`
- **THEN** the port id is stored as `2001:db8::9`

#### Scenario: Unknown family or wrong length
- **WHEN** a network-address identifier has family 6, or family 1 followed by three octets
- **THEN** it is stored as colon-separated hexadecimal, for example `01:0a:63:00`

#### Scenario: MAC identifier of the wrong length
- **WHEN** a chassis id of subtype macAddress has five octets
- **THEN** it is stored as colon-separated hexadecimal, not as text

#### Scenario: Printable text
- **WHEN** a chassis id of subtype local is the UTF-8 text `lab-ph-01`, or a `sysDescr` contains line feeds
- **THEN** it is stored as that text

#### Scenario: Bytes that are not printable text
- **WHEN** an identifier, a system name, an interface alias or a CDP device identifier contains octets that are not valid UTF-8, or control characters other than tab, carriage return and line feed
- **THEN** it is stored as colon-separated hexadecimal, and no stored value contains U+FFFD

#### Scenario: Trailing NUL padding
- **WHEN** an agent sends a system name `lab-sw-01` followed by NUL octets
- **THEN** it is stored as `lab-sw-01`

#### Scenario: Lab run without replacement characters
- **WHEN** the end-to-end lab run finishes
- **THEN** no text value in the database contains U+FFFD

### Requirement: RF-13 Forwarding entries
The system SHALL store each learned forwarding entry with the reporting device, the filtering database (none for `dot1dTpFdbTable`), the MAC address, the bridge port, the interface, the physical port and the VLAN, keyed by device, filtering database, MAC address and bridge port, with no distinction between missing filtering databases. Presence SHALL follow the store's rule, so an entry on a port that the latest complete walk no longer confirms is no longer present. It SHALL store only entries with status `learned` and SHALL count the others per status (`other`, `invalid`, `self`, `mgmt`) in the query's store result without storing them. The bridge port SHALL be translated to an `ifIndex` with `dot1dBasePortIfIndex` (method `fdb-bridge-port-ifindex`) and the filtering database to a VLAN with `dot1qVlanFdbId` (method `fdb-id-vlan`), both as observed cross-references citing the queries used; a translation that cannot be made SHALL leave the value empty with its reason: `bridge_port_zero`, `bridge_port_not_mapped` or `interface_unknown` for the port, and `bridge_mib`, `fdb_id_not_mapped`, `fdb_id_shared` or `vlan_table_unavailable` for the VLAN. The interface SHALL be translated to its physical port by following the lower layers in `ifStackTable` (method `fdb-ifstack-lower-layer`, observed, citing the `ifStackTable` query and the interface of each step). Which rows count:
- only rows with `ifStackStatus` `active`; rows that are `notInService`, `notReady` or have any other or invalid status SHALL add no relation;
- rows with higher layer 0 SHALL be ignored;
- a row with lower layer 0 SHALL only end the walk at that interface.

How the walk ends:
- It SHALL stop at an interface with no active lower layer.
- An interface without active stack rows SHALL be its own port.
- An interface with several active lower layers is an ambiguous branch, and the walk SHALL stop there. The port SHALL be described as a link aggregate, with no failure, only when its `ifType` is `ieee8023adLag`; otherwise the port SHALL be that interface with reason `stack_branch_ambiguous`.
- When the translation cannot be made otherwise, the port SHALL be the bridge-port interface, or the last known one, with reason `stack_table_unavailable`, `stack_incomplete`, `lower_layer_unknown` or `stack_loop`.

#### Scenario: Entry from Q-BRIDGE-MIB
- **WHEN** `lab-sw-01`'s `dot1qTpFdbTable` holds a learned entry in filtering database 3 on bridge port 2
- **THEN** it is stored with `ifIndex` 502, the interface `ge-0/0/1`, port `ifIndex` 502, VLAN 10, the bridge port and its provenance, the port and VLAN translations observed with their methods and queries

#### Scenario: Entry from BRIDGE-MIB
- **WHEN** `lab-sw-02`'s `dot1dTpFdbTable` holds a learned entry on bridge port 3
- **THEN** it is stored without filtering database, with `ifIndex` 3 and no VLAN, with VLAN reason `bridge_mib`, and with port `ifIndex` 3 and stack reason `stack_table_unavailable`, because `lab-sw-02` has no `ifStackTable`

#### Scenario: Bridge port on a logical unit
- **WHEN** `lab-sw-01`'s bridge port 24 points to `ifIndex` 550 (`ge-0/0/23.0`) and `ifStackTable` has the row `550.524`
- **THEN** its entries are stored with `ifIndex` 550 and port `ifIndex` 524 (`ge-0/0/23`), the port translation observed with method `fdb-ifstack-lower-layer`

#### Scenario: Physical port without stack rows
- **WHEN** a bridge port points to an interface that has no row in a complete `ifStackTable`
- **THEN** the port is that interface, with no stack reason

#### Scenario: Logical unit over a link aggregate
- **WHEN** a logical unit's lower layer is an interface of `ifType` `ieee8023adLag` with two active lower layers
- **THEN** the port is the aggregate, with no stack reason

#### Scenario: Ambiguous branch
- **WHEN** a logical unit's lower layer is an interface of `ifType` `propVirtual` with two active lower layers
- **THEN** the port is that interface, with stack reason `stack_branch_ambiguous`

#### Scenario: Relation not in service
- **WHEN** a logical unit's only stack row towards a physical port has `ifStackStatus` `notInService`
- **THEN** that row is ignored and the logical unit is its own port

#### Scenario: Rows with layer 0
- **WHEN** `ifStackTable` holds `0.550`, `550.524` and `524.0`, all active
- **THEN** the row `0.550` is ignored, the walk goes from 550 to 524, and `524.0` ends it at 524

#### Scenario: Same MAC address on another bridge port
- **WHEN** a complete walk has a MAC address on bridge port 3, and an earlier walk stored it on bridge port 2 in the same filtering database
- **THEN** a second entry is stored for bridge port 3, and the bridge port 2 entry is no longer present but kept

#### Scenario: Lower layer that is not an interface
- **WHEN** a stack row names a lower layer that is not an interface of the device
- **THEN** the port is the last known interface, with stack reason `lower_layer_unknown`

#### Scenario: Loop in the stack rows
- **WHEN** the stack rows form a loop
- **THEN** the port is the bridge-port interface, with stack reason `stack_loop`

#### Scenario: Self and management entries
- **WHEN** a forwarding table holds entries with status `self` and `mgmt`, as `lab-sw-01` does
- **THEN** they are not stored and their counts per status are recorded in the query's store result

#### Scenario: Bridge port not in the bridge port table
- **WHEN** a learned entry's bridge port has no row in `dot1dBasePortTable`
- **THEN** the entry is stored without `ifIndex` or interface, with port reason `bridge_port_not_mapped`

#### Scenario: Filtering database shared by two VLANs
- **WHEN** `dot1qVlanFdbId` gives the same filtering database for VLANs 10 and 30
- **THEN** entries of that filtering database are stored without VLAN, with VLAN reason `fdb_id_shared`

#### Scenario: VLAN table not available
- **WHEN** Q-BRIDGE-MIB gave forwarding entries and `dot1qVlanCurrentTable` is `not_available` or did not answer
- **THEN** the entries are stored without VLAN, with VLAN reason `vlan_table_unavailable`

#### Scenario: Multicast MAC address
- **WHEN** a learned entry holds a MAC address with the group bit set
- **THEN** it is rejected as an invalid value, counted in the query record without the raw value, and the rest of the batch is stored

### Requirement: Aggregate members
The system SHALL store the aggregate-member relation read from `ifStackTable` as observed data of the device: one record per active stack row whose higher layer is an interface of `ifType` `ieee8023adLag` and whose lower layer is not 0, holding the device, the aggregate interface, the member `ifIndex` and the member interface when it is known, keyed by device, aggregate interface and member `ifIndex`. Each record SHALL carry one observed provenance group whose source is the `ifStackTable` query. Presence SHALL follow the store's rule, so a member that the latest complete `ifStackTable` walk no longer has is no longer present. Rows that are not active, rows with lower layer 0, and stack rows whose higher layer is not an aggregate SHALL NOT be stored as members. The relation SHALL be available when reading, so that the port role of an aggregate can use it.

#### Scenario: Members of the lab aggregate
- **WHEN** `lab-sw-01`'s `ifStackTable` holds the active rows `560.525` and `560.526`, and `ae0` (`ifIndex` 560) has `ifType` `ieee8023adLag`
- **THEN** two member records are stored for `ae0`, with members `ge-0/0/24` and `ge-0/0/25`, observed, citing the `ifStackTable` query

#### Scenario: Member row not in service
- **WHEN** an aggregate's stack row towards a port has `ifStackStatus` `notInService`
- **THEN** no member record is stored for that port

#### Scenario: Member removed from the aggregate
- **WHEN** a later complete `ifStackTable` walk no longer has a stored member row
- **THEN** that member record is no longer present, but kept with its last seen time

#### Scenario: Partial interface stack walk
- **WHEN** the latest `ifStackTable` walk is `partial`
- **THEN** stored members not read by it stay present with their earlier last seen time, and the walk's status is available to the role computation


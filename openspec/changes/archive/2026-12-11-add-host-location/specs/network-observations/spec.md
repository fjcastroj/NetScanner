## ADDED Requirements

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

# topology-view Specification

## Purpose

Defines how the topology is computed when read from the stored inventory and
LLDP and CDP neighbour entries, with no SNMP query: managed, unmanaged and
ambiguous nodes and their identity, confirmed and one-sided links, stale
elements, groups of unmanaged neighbours, managed devices without known
adjacencies, and the provenance of every node and link.

## Requirements
### Requirement: RF-19 Topology computed from stored data
The system SHALL build the topology when it is read, from one consistent snapshot of the stored inventory and LLDP and CDP neighbour entries, using the neighbour view's match with the inventory, without sending any SNMP query and without storing nodes, links or groups.

#### Scenario: Topology of the lab
- **WHEN** the topology is read after the end-to-end lab run
- **THEN** it holds the four lab devices as managed nodes, the unmanaged neighbours `lab-ap-01`, `lab-ph-01`, `lab-cam-01` and the four phones of `lab-sw-03`, and one link per adjacency

#### Scenario: Reading sends and stores nothing
- **WHEN** the topology is read
- **THEN** no SNMP datagram is sent and no row is written or changed

#### Scenario: The topology follows the inventory
- **WHEN** a device that a neighbour advertises is discovered after the neighbour entry was stored
- **THEN** the next read shows that neighbour as the managed node of that device, and no stored record is changed

### Requirement: Nodes and their identity
The topology SHALL hold one managed node per inventoried device, and SHALL represent each remote end that no device matches as an unmanaged node. Unmanaged remote ends SHALL be one node when they share a key: an LLDP chassis subtype and identifier, or a CDP device identifier; that merge SHALL be inferred with the method `topology-same-chassis` and evidence naming the entries merged. A remote end with no chassis identifier SHALL be a node of its own. An entry whose match is a conflict SHALL end on an ambiguous node of its own, which lists the candidate devices with their evidence and is never merged with a managed node. An LLDP report and a CDP report SHALL NOT be merged into one node.

#### Scenario: Neighbour reported by two devices
- **WHEN** `lab-sw-01` and `lab-sw-03` both report `lab-ap-01` with the same chassis identifier
- **THEN** the topology holds one node for `lab-ap-01` with two links, inferred by `topology-same-chassis` with both entries as evidence

#### Scenario: Neighbour linked to a device
- **WHEN** the entry of `lab-sw-01` towards `srx-01` is linked by the neighbour view
- **THEN** its remote end is the managed node of `srx-01`, and the link carries the match's methods and evidence as an inferred identity

#### Scenario: Remote end without chassis identifier
- **WHEN** two entries without a chassis identifier report the same system name
- **THEN** they are two unmanaged nodes, because a name is not an identity

#### Scenario: Conflicting identity
- **WHEN** an entry's match is a conflict between two devices
- **THEN** it ends on an ambiguous node that lists both candidate devices with their evidence, and no link to either managed node is drawn for it

#### Scenario: Same neighbour over LLDP and CDP
- **WHEN** a device reports an unmanaged neighbour over LLDP and over CDP
- **THEN** the topology holds one node per protocol report, because LLDP chassis identifiers and CDP device identifiers cannot be compared

### Requirement: RF-19 Links between interfaces
The topology SHALL hold one link per adjacency between a local interface (or local port when it is not mapped) and a remote port. A link SHALL be confirmed when two managed devices report each other and each one's reported remote port identifies the other's local port (same LLDP port identifier and subtype, or for CDP the same interface name), inferred with the method `topology-mutual-adjacency`; and seen from one side otherwise. When two devices report each other without coherent ports, each report SHALL stay a one-sided link marked as having a mutual report with different ports. Reports of the same adjacency from the same side SHALL be one link. The existence of a link SHALL be observed from the entries that report it, and the identity of its remote end SHALL be inferred with the neighbour view's methods and evidence.

#### Scenario: Confirmed link
- **WHEN** `lab-sw-01` reports `lab-sw-03` on `ge-0/0/22` with remote port `ge-0/0/0`, and `lab-sw-03` reports `lab-sw-01` on `ge-0/0/0` with remote port `ge-0/0/22`
- **THEN** there is one confirmed link between those two interfaces, supported by both entries, with the method `topology-mutual-adjacency`

#### Scenario: Link seen from one side
- **WHEN** `lab-sw-01` reports `lab-sw-02`, which has no LLDP-MIB, or `srx-01`, which reports no neighbours
- **THEN** the link is seen from one side, supported by `lab-sw-01`'s entry only

#### Scenario: Mutual reports with different ports
- **WHEN** two devices report each other but the remote port that one reports is not the local port of the other's report
- **THEN** both reports are one-sided links, each marked as having a mutual report with different ports

#### Scenario: Local port not mapped
- **WHEN** an entry's local port could not be mapped to an interface
- **THEN** its link starts at the local port number, with the mapping failure reason

### Requirement: RF-30 Stale nodes and links
A link SHALL be stale when every entry that supports it is stale; an unmanaged or ambiguous node SHALL be stale when every entry that supports it is stale; a managed node SHALL be stale when its system group is stale. Stale elements SHALL be returned and marked, never removed, and the response SHALL let a client hide them.

#### Scenario: Device excluded from a later run
- **WHEN** a second lab run excludes `lab-sw-03` and the topology is read with a staleness period shorter than the time between the runs
- **THEN** the links that only `lab-sw-03` reports and its phones' group are stale, the confirmed link with `lab-sw-01` is not stale because `lab-sw-01`'s entry is current, and `lab-ap-01` is not stale because `lab-sw-01` still reports it

#### Scenario: Stale elements kept
- **WHEN** every entry of a link is stale
- **THEN** the link is returned, marked stale, with its last seen time

### Requirement: Groups of unmanaged neighbours
The topology SHALL group unmanaged nodes that are not ambiguous, whose links all end on the same single managed device, and that have the same kind, when there are at least three of them. The kind SHALL be derived from the decoded capabilities, first match wins: telephone, WLAN access point, router, switch (LLDP bridge or CDP switch or transparent bridge), station (LLDP station only or CDP host), other, and unknown when no capability was retrieved. A group SHALL carry its device, kind, member count and members, and SHALL be stale only when all its members are stale.

#### Scenario: Phones of an access switch
- **WHEN** `lab-sw-03` reports four phones that no other device reports
- **THEN** the topology holds one group of kind telephone on `lab-sw-03` with four members

#### Scenario: Too few to group
- **WHEN** `lab-sw-01` reports one phone, `lab-ph-01`
- **THEN** it is not grouped

#### Scenario: Neighbour of several devices
- **WHEN** an unmanaged node such as `lab-ap-01` has links to two devices
- **THEN** it is never part of a group

### Requirement: RF-19 Managed devices without known adjacencies
Every managed device SHALL be a node of the topology, also when no link touches it. Such a node SHALL be marked as having no known adjacencies, and SHALL NOT be hidden by any filter other than the stale filter when it is stale. The mark SHALL mean only that no device reported an adjacency with it over LLDP or CDP, not that the device is disconnected.

#### Scenario: Firewall discovered alone
- **WHEN** a lab run with `srx-01` as its only seed and maximum depth 0 is read
- **THEN** the topology holds the managed node of `srx-01` with no links, marked as having no known adjacencies, with its LLDP state `empty`

#### Scenario: Device reported by a neighbour
- **WHEN** the end-to-end lab run is read
- **THEN** `srx-01` is not marked, because `lab-sw-01` reports an adjacency with it, even though `srx-01` reports none itself

### Requirement: RF-06 Neighbour data state of managed nodes
Each managed node SHALL carry the latest outcome of its LLDP and CDP neighbour tables, so that a node without links can be told apart as having no neighbours, tables not supported, or tables that did not answer.

#### Scenario: Supported but empty
- **WHEN** `srx-01`, whose `lldpRemTable` answered empty, is read
- **THEN** its node has no links and its LLDP state is `empty`

#### Scenario: Not supported
- **WHEN** a device answered `noSuchObject` to the probe of `lldpRemTable`, as the scripted agent does
- **THEN** its node carries the LLDP state `not_available`

#### Scenario: No response
- **WHEN** the latest `lldpRemTable` query of a device had no response and earlier entries exist
- **THEN** its links from those entries are kept with their own last seen times, and its node carries the LLDP state `no_response`

### Requirement: RF-29 Provenance of nodes and links
Every node and link SHALL carry its origin, the methods and versions that support it, the identifiers of the neighbour entries and records it rests on, and its first and last seen times, age and staleness, so that a client can show them and fetch the full evidence from the neighbour view.

#### Scenario: Detail of a confirmed link
- **WHEN** the confirmed link between `lab-sw-01` and `lab-sw-03` is read
- **THEN** it lists both entries with their devices, local interfaces, remote ports, last seen times and staleness, the observed origin of the adjacency, and the inferred identity of each end with its methods


## MODIFIED Requirements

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

## MODIFIED Requirements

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

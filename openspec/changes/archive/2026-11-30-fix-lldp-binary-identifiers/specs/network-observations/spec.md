## ADDED Requirements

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

## MODIFIED Requirements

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

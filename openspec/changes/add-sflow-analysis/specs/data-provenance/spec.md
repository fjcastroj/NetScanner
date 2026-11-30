## MODIFIED Requirements

### Requirement: RF-28 Provenance of every stored datum
The system SHALL store, for every datum, the device that reported it, the MIB object or protocol it was read from, the query and collection run that produced it, the times it was first and last seen, and whether it is observed or inferred. For data that a device sends on its own instead of answering a query (sFlow), the reception record of the device's interval SHALL take the place of the query and run: it identifies the device, the agent and source addresses, the protocol `sFlow v5`, the interval and what was received in it.

#### Scenario: Datum recorded from a query
- **WHEN** an interface is stored from a successful IF-MIB::ifTable query on lab-sw-01 at 10.99.0.11
- **THEN** reading it back returns lab-sw-01 as reporting device, `IF-MIB::ifTable` as source, the query and run identifiers, its first and last seen times and the origin `observed`

#### Scenario: Datum without a source
- **WHEN** code tries to store a datum without a reference to the query that produced it, or for sFlow data to its reception record
- **THEN** the store rejects it and nothing is written

#### Scenario: Datum sent by the device
- **WHEN** a counter sample of `lab-sw-01` is stored
- **THEN** reading it back returns `lab-sw-01` as reporting device, `sFlow v5` as protocol, the reception record of its interval, the time it was received and the origin `observed`

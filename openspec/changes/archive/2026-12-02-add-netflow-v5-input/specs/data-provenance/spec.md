## MODIFIED Requirements

### Requirement: RF-28 Provenance of every stored datum
The system SHALL store, for every datum, the device that reported it, the MIB object or protocol it was read from, the query and collection run that produced it, the times it was first and last seen, and whether it is observed or inferred. For data that a device sends on its own instead of answering a query (sFlow, NetFlow), the reception record of the device's interval SHALL take the place of the query and run: it identifies the device, the agent or exporter address, the source address, the listen port, the protocol (`sFlow v5` or `NetFlow v5`), how the device was attributed, the interval and what was received in it.

#### Scenario: Datum recorded from a query
- **WHEN** an interface is stored from a successful IF-MIB::ifTable query on lab-sw-01 at 10.99.0.11
- **THEN** reading it back returns lab-sw-01 as reporting device, `IF-MIB::ifTable` as source, the query and run identifiers, its first and last seen times and the origin `observed`

#### Scenario: Datum without a source
- **WHEN** code tries to store a datum without a reference to the query that produced it, or for sFlow or NetFlow data to its reception record
- **THEN** the store rejects it and nothing is written

#### Scenario: Datum sent by the device
- **WHEN** a counter sample of `lab-sw-01` is stored
- **THEN** reading it back returns `lab-sw-01` as reporting device, `sFlow v5` as protocol, the reception record of its interval, the time it was received and the origin `observed`

#### Scenario: NetFlow datum
- **WHEN** a counted NetFlow value of `srx-01` is stored
- **THEN** reading it back returns `srx-01` as device, `NetFlow v5` as protocol, the reception record of its interval with its attribution, the traffic interval, the origin `observed` and the method `netflow-exporter-count`

## ADDED Requirements

### Requirement: Device attribution of pushed data
The reception record SHALL store how its device was attributed as a group of fields of its own, apart from the origin of the values it holds: for sFlow, the method `sflow-agent-address` and origin `observed`, because the agent address is a field the protocol defines; for NetFlow, the method `netflow-port-assignment` or `netflow-source-address` and origin `inferred`, because nothing in a NetFlow v5 datagram names its exporter, with evidence holding the listen port, the assigned or source address and a reference to the inventory address row it matched with that row's run and source. The store SHALL reject a NetFlow reception record without attribution method or evidence.

#### Scenario: Attribution by port
- **WHEN** a NetFlow reception of `srx-01` attributed by the assignment of port 2055 is read
- **THEN** its attribution is `inferred`, method `netflow-port-assignment`, with port 2055, the address 10.99.0.13 and the address row it matched

#### Scenario: Attribution without evidence
- **WHEN** code tries to store a NetFlow reception record without attribution evidence
- **THEN** the store rejects it and nothing is written

#### Scenario: Origin of values kept apart
- **WHEN** a counted NetFlow value is read from a reception attributed by port
- **THEN** the value's origin is `observed` and the reception's attribution origin is `inferred`, each shown in its own field

### Requirement: Origin of a value by its basis
A traffic value SHALL be observed only when it is a sum of counts made by the device for flows lying wholly inside the interval, under a header that declares no sampling; a value scaled by a sampling rate or apportioned between intervals SHALL be inferred, with its method and evidence (the parts, the rates, the variance, and for apportioned parts the bytes apportioned). A read SHALL never present an inferred part as observed.

#### Scenario: Apportioned value
- **WHEN** an interval's value includes parts of a flow that crossed its boundary
- **THEN** that value is `inferred` with the method `netflow-uniform-apportioning` among its parts

#### Scenario: Header that declares no sampling
- **WHEN** the counted value is read
- **THEN** its method description states that it relies on the header's declaration of no sampling and that NetFlow v5 counts Layer 3 bytes

## ADDED Requirements

### Requirement: RF-11 Neighbour endpoint
The API SHALL provide a read-only route `GET /api/devices/{device_id}/neighbors` that returns the neighbour entries of one device, as the device-neighbors capability defines them: each entry with its fields and provenance, its local port, its decoded capabilities, its match with the inventory or its candidacy result, and the state of the device's neighbour tables. The route SHALL require an administrator session, SHALL send no SNMP query, and SHALL leave the device detail response unchanged.

#### Scenario: Neighbours of a lab device
- **WHEN** the neighbours of `lab-sw-01` are requested after the lab run
- **THEN** the API answers 200 with its five LLDP entries, `srx-01` and `lab-sw-02` linked with their device identifiers and names, and the others with their candidacy result

#### Scenario: Unknown device
- **WHEN** the neighbours of a device identifier that does not exist are requested
- **THEN** the API answers 404 with the same message as the device detail

#### Scenario: Device without neighbours
- **WHEN** the neighbours of `srx-01` are requested
- **THEN** the API answers 200 with an empty list and the state of its neighbour tables

#### Scenario: Neighbour route needs a session
- **WHEN** the route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers it

#### Scenario: Linked device in the response
- **WHEN** an entry is linked to a device
- **THEN** the response gives the device's identifier and name, the origin `inferred`, each supporting method with its version, and the evidence, so that the interface can link to the device without another request

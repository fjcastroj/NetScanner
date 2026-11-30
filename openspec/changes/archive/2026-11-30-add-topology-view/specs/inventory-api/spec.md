## ADDED Requirements

### Requirement: RF-19 RF-21 Topology endpoint
The API SHALL provide a read-only route `GET /api/topology` that returns the topology as the topology-view capability defines it: nodes, links and groups as plain data with their provenance, plus the counts and the element ceiling. The route SHALL require an administrator session and SHALL send no SNMP query. When the number of nodes plus links would exceed `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` (5000 by default, between 100 and 50000), the API SHALL answer 422 with the reason `topology_limit`, the element count and the ceiling, and no partial topology.

#### Scenario: Topology of the lab
- **WHEN** the topology is requested after the lab run
- **THEN** the API answers 200 with the four managed nodes, the unmanaged nodes, the phone group of `lab-sw-03`, the confirmed link between `lab-sw-01` and `lab-sw-03`, and the one-sided links

#### Scenario: Above the ceiling
- **WHEN** the topology has more elements than the ceiling
- **THEN** the API answers 422 with the reason `topology_limit`, the count and the ceiling, without nodes or links

#### Scenario: Topology route needs a session
- **WHEN** the route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers it

#### Scenario: Invalid ceiling
- **WHEN** `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` is outside 100 to 50000
- **THEN** the API does not start and names the setting, without echoing other values

## MODIFIED Requirements

### Requirement: RF-11 Inventory endpoints
The API SHALL provide a device list with name, management address, vendor, model, software version, interface count and first and last seen, and a device detail with its attribute groups, addresses and interfaces, each value with its origin, method, source, age and staleness.

#### Scenario: Device list
- **WHEN** the device list is requested after the lab run
- **THEN** it returns the four lab devices with their summary fields and staleness

#### Scenario: Inferred value in the detail
- **WHEN** the detail of `srx-01` is requested
- **THEN** its model is returned as inferred with its method and its evidence fragments, and its interfaces as observed with their source table and age

### Requirement: RF-11 Neighbour endpoint
The API SHALL provide a read-only route `GET /api/devices/{device_id}/neighbors` that returns the neighbour entries of one device, as the device-neighbors capability defines them: each entry with its fields and provenance, its local port, its decoded capabilities, its match with the inventory or its candidacy result, and the state of the device's neighbour tables. The route SHALL require an administrator session, SHALL send no SNMP query, and SHALL leave the device detail response unchanged.

#### Scenario: Neighbours of a lab device
- **WHEN** the neighbours of `lab-sw-01` are requested after the lab run
- **THEN** the API answers 200 with its six LLDP entries, `srx-01`, `lab-sw-02` and `lab-sw-03` linked with their device identifiers and names, and the others with their candidacy result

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

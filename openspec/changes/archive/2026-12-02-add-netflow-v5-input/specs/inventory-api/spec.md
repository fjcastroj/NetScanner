## MODIFIED Requirements

### Requirement: RF-26 RF-27 Traffic endpoints
The API SHALL provide read-only routes, behind the administrator session and covered by the route enumeration test:
- `GET /api/traffic/interfaces`: inbound and outbound bytes and bit rates per device interface and source over a range, with the counter-sample rates beside them, every value with its source, origin, method, parts with their basis, sample or flow count and sampling rates, and per interval for a chart, each interval with its provisional flag;
- `GET /api/traffic/top`: the top senders, receivers or protocols over a range, optionally for one device, per source, with the "other" bucket;
- `GET /api/traffic/deviations`: the deviations over a range, per source, with their evidence;
- `GET /api/traffic/status`: accepted datagrams per agent or exporter with its attribution, drops per reason, protocol and port, the NetFlow port assignments with their resolution state and mismatches, and per NetFlow exporter the lost flows, out-of-order datagrams, restarts and clock offset, per interval.

Every device entry SHALL carry its attribution method and origin. Fields present before this change SHALL keep their names and meaning; new fields are only added. A range SHALL have both bounds with a time zone and SHALL NOT be longer than the retention period; otherwise the API SHALL answer 422 naming the field. The routes SHALL send no SNMP query and nothing to the network.

#### Scenario: Interface usage of the lab
- **WHEN** the interface usage of the last 30 minutes is requested after the generator sent for two intervals
- **THEN** `lab-sw-01`'s interfaces in the generator's pattern have estimates marked `inferred` with method `sflow-sample-scaling`, their sample counts and sampling rates, and the counter-sample rates marked `observed`

#### Scenario: NetFlow interface usage of the lab
- **WHEN** the interface usage is requested after the NetFlow generator sent for three intervals
- **THEN** `srx-01`'s interfaces have values with source `netflow`, their counted and apportioned parts with origins and methods, the attribution `netflow-port-assignment` marked `inferred`, and the recent intervals marked provisional

#### Scenario: Top senders
- **WHEN** the top senders of the same range are requested
- **THEN** they come in decreasing order of estimated bytes with their sample counts, and "other" holds the rest

#### Scenario: Deviation in the lab
- **WHEN** the deviations of a range that includes the generator's spike are requested
- **THEN** the spiking sender is reported with the factor, the mean and the baseline intervals

#### Scenario: NetFlow status
- **WHEN** the receiver status is read after the NetFlow generator withheld one datagram and datagrams arrived on an unassigned port
- **THEN** it shows the assignment of port 2055 as `resolved` to `srx-01`, the lost flows of `srx-01`, and `unknown_exporter` drops on the unassigned port, without any address of the dropped datagrams

#### Scenario: Existing fields kept
- **WHEN** the API responses for the sFlow lab data are compared with those recorded before this change
- **THEN** every field present before has the same name and value

#### Scenario: Range too long or without time zone
- **WHEN** a range is longer than the retention period or a bound lacks a time zone
- **THEN** the API answers 422 naming the field

#### Scenario: Traffic routes need a session
- **WHEN** any traffic route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers every new route

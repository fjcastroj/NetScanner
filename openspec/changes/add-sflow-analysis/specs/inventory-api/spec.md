## ADDED Requirements

### Requirement: RF-26 RF-27 Traffic endpoints
The API SHALL provide read-only routes, behind the administrator session and covered by the route enumeration test:
- `GET /api/traffic/interfaces`: estimated inbound and outbound bytes and bit rates per agent interface over a range, with the counter-sample rates beside them, every value with its origin, method, sample count and sampling rates, and per interval for a chart;
- `GET /api/traffic/top`: the top senders, receivers or protocols over a range, optionally for one device, with the "other" bucket;
- `GET /api/traffic/deviations`: the deviations over a range, with their evidence;
- `GET /api/traffic/status`: accepted datagrams per agent and drops per reason, per interval.

A range SHALL have both bounds with a time zone and SHALL NOT be longer than the retention period; otherwise the API SHALL answer 422 naming the field. The routes SHALL send no SNMP query and nothing to the network.

#### Scenario: Interface usage of the lab
- **WHEN** the interface usage of the last 30 minutes is requested after the generator sent for two intervals
- **THEN** `lab-sw-01`'s interfaces in the generator's pattern have estimates marked `inferred` with method `sflow-sample-scaling`, their sample counts and sampling rates, and the counter-sample rates marked `observed`

#### Scenario: Top senders
- **WHEN** the top senders of the same range are requested
- **THEN** they come in decreasing order of estimated bytes with their sample counts, and "other" holds the rest

#### Scenario: Deviation in the lab
- **WHEN** the deviations of a range that includes the generator's spike are requested
- **THEN** the spiking sender is reported with the factor, the mean and the baseline intervals

#### Scenario: Range too long or without time zone
- **WHEN** a range is longer than the retention period or a bound lacks a time zone
- **THEN** the API answers 422 naming the field

#### Scenario: Traffic routes need a session
- **WHEN** any traffic route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers every new route

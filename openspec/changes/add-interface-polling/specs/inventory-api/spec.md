# Spec Delta

## MODIFIED Requirements

### Requirement: Run endpoints
The API SHALL provide endpoints to start a discovery run, list runs, and read one run with its status, timing, progress counts computed from stored records and, when finished, its report. The run list SHALL return discovery and rediscovery runs unless a kind is requested, and SHALL return polling runs only when the kind `polling` is requested.

#### Scenario: Following a run
- **WHEN** the client reads a running run
- **THEN** it receives the status and the counts of devices reached, candidates skipped per reason and queries sent so far

#### Scenario: Run list with polling cycles
- **WHEN** the run list is requested without a kind after one discovery run and twenty polling cycles
- **THEN** it returns the discovery run only, and requesting the kind `polling` returns the twenty cycles

## ADDED Requirements

### Requirement: RF-07 Monitoring endpoints
The API SHALL provide endpoints to select and deselect an interface for monitoring, to list the monitored interfaces with their latest values, and to read the rate series of one interface over a range no longer than the retention period, with every rate carrying its origin, method, flags and sources, and every gap its reason.

#### Scenario: Selecting an unknown interface
- **WHEN** monitoring is requested for an interface that does not exist
- **THEN** the API answers 404

#### Scenario: Selecting above the ceiling
- **WHEN** an interface is selected while the ceiling is reached
- **THEN** the API answers 422 with the reason `monitor_limit`

#### Scenario: Monitored interface list
- **WHEN** the list is requested after two cycles over interface 3 of `lab-sw-01`
- **THEN** it returns that interface with its device, names, speed, counter width, latest sample time and age, status `current`, and latest rates with origin and flags

#### Scenario: Latest sample too old
- **WHEN** the latest sample of a monitored interface is older than three polling intervals
- **THEN** its status is `not_current`

#### Scenario: Rate series
- **WHEN** the series of an interface of `lab-sw-02` is requested
- **THEN** each point holds its interval, traffic rates, error and discard increments and rates per second, origin, method and flags, the 32-bit points at 1 Gbit/s are inferred with the flag `unreliable`, and the gaps state their reasons

#### Scenario: Series in pages
- **WHEN** a range holds more points than the page limit
- **THEN** the response returns one page and a cursor for the next one, and following the cursors returns every point of the range exactly once

#### Scenario: Range too long
- **WHEN** a series is requested for a range longer than the retention period
- **THEN** the API answers 422 naming the field

#### Scenario: Monitoring routes need a session
- **WHEN** any monitoring route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers every new route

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

#### Scenario: Repeating the same monitoring state
- **WHEN** an interface is selected twice, or deselected while already unselected
- **THEN** the API answers 200 without opening another period, resetting the counter width or changing the ended period

#### Scenario: Two requests for the final slot
- **WHEN** two concurrent requests select different interfaces with only one slot left
- **THEN** only one selection is stored and the other request answers 422 with `monitor_limit`

#### Scenario: Monitored interface list
- **WHEN** the list is requested after two cycles over interface 3 of `lab-sw-01`
- **THEN** it returns that interface with its device, names, speed, counter width, latest sample time and age, status `current`, and latest rates with origin and flags, together with the number of consecutive overrun cycles and the maximum number of monitored interfaces

#### Scenario: Latest pair is a gap, or there is no pair yet
- **WHEN** the latest pair of samples of a monitored interface is a gap, or the interface has a single sample in its active selection
- **THEN** the list gives no latest rates and, for the gap, its reason in `latest_rate_gap`; with a single sample both are empty and the status is `current`

#### Scenario: Latest sample too old
- **WHEN** the latest sample of a monitored interface is older than three polling intervals
- **THEN** its status is `not_current`

#### Scenario: No sample in the active period
- **WHEN** a monitored interface has no sample for its active selection
- **THEN** its status is `no_sample`, even if an earlier selection has retained samples

#### Scenario: Rate series
- **WHEN** the series of an interface of `lab-sw-02` is requested
- **THEN** each point holds its interval, traffic rates, error and discard increments and rates per second, origin, method and flags, the 32-bit points at 1 Gbit/s are inferred with the flag `unreliable`, and the gaps state their reasons

#### Scenario: Series in pages
- **WHEN** a range holds more points than the page limit
- **THEN** the response returns one page and a cursor for the next one, and following the cursors returns every point of the range exactly once

#### Scenario: Pair crosses a range or page boundary
- **WHEN** a point's final sample is in the range and its preceding sample is before the range or on a previous page
- **THEN** the point is returned once, on the page containing its final sample

#### Scenario: Invalid cursor or date-time without a time zone
- **WHEN** the cursor is invalid or modified, or either bound lacks a time zone
- **THEN** the API answers 422 naming the invalid field

#### Scenario: Range too long
- **WHEN** a series is requested for a range longer than the retention period
- **THEN** the API answers 422 naming the field

#### Scenario: Monitoring routes need a session
- **WHEN** any monitoring route is called without a session
- **THEN** the API answers 401, and the route enumeration test covers every new route

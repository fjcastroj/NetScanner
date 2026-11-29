# interface-polling Specification

## Purpose

Defines how the interfaces selected by the administrator are polled: the
selection and its ceiling, the polling cycles and their load limits, the
samples and their query records, the rates computed when reading with their
origin, method, flags and evidence, agent restarts, and the retention of
samples.

## Requirements
### Requirement: RF-07 Interfaces selected for monitoring
The system SHALL poll only the interfaces the administrator has selected, SHALL record each monitoring period of an interface as its own selection with an identifier, a start and, once deselected, an end, SHALL limit the number of active selections to `NETSCANNER_MONITOR_MAX_INTERFACES`, and SHALL send no polling datagram while no selection is active.

#### Scenario: Interface selected
- **WHEN** the administrator selects interface 3 of `lab-sw-01`
- **THEN** the selection is stored with its time and the next polling cycle queries that interface

#### Scenario: Nothing selected
- **WHEN** no interface is selected
- **THEN** the collector creates no polling run and sends no polling datagram

#### Scenario: Ceiling reached
- **WHEN** the number of selected interfaces equals the ceiling and one more is selected
- **THEN** the selection is refused with the reason `monitor_limit` and the stored selection is unchanged

#### Scenario: Interface deselected
- **WHEN** an interface is deselected
- **THEN** the cycles that start afterwards do not query it, and its samples stay readable until retention removes them

#### Scenario: Interface selected again
- **WHEN** an interface that fell back to 32-bit counters is deselected and selected again
- **THEN** a new selection is created, the next cycle tries the 64-bit counters first, and the earlier samples are kept under the earlier selection

#### Scenario: Selection created during a cycle
- **WHEN** an interface is deselected and selected again while a cycle that polls it is running
- **THEN** that cycle stores its samples under the earlier selection and does not write a counter width to the new one

### Requirement: Polling cycles
The collector SHALL run a polling cycle every `NETSCANNER_MONITOR_INTERVAL`, counted from the start of the previous cycle, as a collection run of kind `polling`, with at most one pending or running polling run, alongside discovery runs.

#### Scenario: Cycle alongside a discovery run
- **WHEN** a polling cycle is due while a discovery run is running
- **THEN** the cycle runs, and no device receives a new request before answering or timing out the previous one from either run

#### Scenario: Cycle longer than the interval
- **WHEN** a cycle lasts longer than the interval
- **THEN** the next cycle starts at the later of the previous start plus the interval and the previous end plus 60 seconds, and its summary records the overrun and how late it started

#### Scenario: Sustained overload
- **WHEN** three consecutive cycles overrun
- **THEN** the collector logs a warning with the run ids and no address, the monitoring list reports the number of consecutive overruns, and cycles keep the 60-second pause

#### Scenario: Collector restarted during a cycle
- **WHEN** the collector restarts while a polling run is running
- **THEN** that run is marked interrupted, and the next cycle starts normally

#### Scenario: Cycle summary
- **WHEN** a cycle finishes
- **THEN** its summary holds the devices queried, the interfaces sampled, the interfaces not queried per reason, the datagrams sent and the duration, all computed from stored records

### Requirement: RNF-03 Scope and credential of each cycle
Each cycle SHALL copy into its parameters the current allowed and excluded ranges, the active credential's identifier without any secret, its limits, the selected interfaces and each device's target address (its latest management address), and SHALL send no datagram to an address that those parameters do not allow.

#### Scenario: Range removed from the settings
- **WHEN** the range of `lab-sw-01`'s management address is removed from the allowed ranges and the next cycle starts
- **THEN** no datagram is sent to `lab-sw-01`, and its selected interfaces are recorded as `out_of_scope` in the summary

#### Scenario: Excluded address
- **WHEN** a device's management address is in an excluded range
- **THEN** it is not queried and its interfaces are recorded as `excluded`

#### Scenario: Device without a management address
- **WHEN** a selected interface belongs to a device with no address of source `management`
- **THEN** it is recorded as `no_management_address` and not queried

#### Scenario: Credential not usable
- **WHEN** a cycle starts and the active credential cannot be decrypted
- **THEN** the run fails with `credential_unreadable` before any datagram

#### Scenario: Secret never exposed by polling
- **WHEN** a cycle runs with a canary community and the agent times out, answers with an error status or sends a malformed datagram
- **THEN** the canary appears in no log record, run parameter, run summary, query record or sample

### Requirement: RF-07 Objects read by each cycle
Each cycle SHALL read, with GET requests only, `sysUpTime.0` and, for each selected interface, the in and out octet counters, in and out errors, in and out discards, `ifOperStatus` and `ifCounterDiscontinuityTime`, using 64-bit octet counters unless the interface has fallen back to 32-bit, with at most `NETSCANNER_MONITOR_MAX_VARBINDS` objects per request, all interfaces of one request belonging to the same device and `sysUpTime.0` in every request.

#### Scenario: Interface with 64-bit counters
- **WHEN** interface 3 of `lab-sw-01` is polled
- **THEN** the request asks for `ifHCInOctets.3` and `ifHCOutOctets.3`, and the sample is stored with counter width 64

#### Scenario: Device with 32-bit counters only
- **WHEN** an interface of `lab-sw-02` with no previous sample is polled and both 64-bit octet counters answer `noSuchObject` or `noSuchInstance`
- **THEN** the same cycle asks for `ifInOctets` and `ifOutOctets`, the sample is stored with counter width 32, and later cycles of the same selection ask for the 32-bit counters first

#### Scenario: Interface that no longer exists
- **WHEN** every counter of a selected interface answers `noSuchInstance`
- **THEN** a sample with status `not_available` is stored, no rate is computed from it, and the rest of the cycle continues

#### Scenario: Object not implemented
- **WHEN** `ifCounterDiscontinuityTime` answers `noSuchObject` and the counters are returned
- **THEN** the sample is stored with status `partial` and that field empty, and rates use the counters

#### Scenario: Device does not answer
- **WHEN** a device does not answer within the timeout and retries
- **THEN** the query is recorded as `no_response`, no sample is stored for its interfaces, and nothing is said about the cause

#### Scenario: Batch without an answer
- **WHEN** a device has three batches and the first one gets no answer within the timeout and retries
- **THEN** the other two batches are not sent in that cycle, the interfaces of all three are recorded under `no_response`, the summary counts one batch queried without an answer and two batches skipped, and no sample is stored for them

#### Scenario: Unexpected failure of one device
- **WHEN** an unexpected exception occurs while one device is being polled
- **THEN** that device's interfaces not yet sampled are recorded as `internal_error` with the stage and the exception's class name only, and the other devices of the cycle are polled and their samples stored

#### Scenario: Response too big
- **WHEN** a request with four interfaces is answered with `tooBig`
- **THEN** it is sent again as two requests of two interfaces, each with its own query record, down to one interface, and an interface that still gets `tooBig` is recorded with outcome `error` and that category

#### Scenario: Error status
- **WHEN** a request is answered with an error status such as `genErr`
- **THEN** the query is recorded as `error` with that category and no sample is stored for its interfaces

### Requirement: Polling queries apart from the inventory
Polling queries SHALL be recorded with the project query names `NETSCANNER::ifCounters64` or `NETSCANNER::ifCounters32`, and polling SHALL NOT write to any inventory table, so that presence, staleness and the latest complete query of inventory data do not change because of polling.

#### Scenario: Presence after polling
- **WHEN** a cycle polls interfaces of `lab-sw-01` after a discovery run
- **THEN** the latest complete `IF-MIB::ifXTable` query of `lab-sw-01` is still the discovery query, and the interfaces' last seen times are unchanged

### Requirement: RF-28 Samples with provenance
Each sample SHALL store its run, its query, the device, the interface, its selection, the time the response was received, the `sysUpTime` value, the counter width, the values read, its status, and the interface speed and type that the inventory held when the cycle was created with the query that last confirmed the speed; it SHALL be rejected when its device or run differs from its query's or when it has no query, and when a value is out of the range of its SNMP type, counting the rejection in the query record.

#### Scenario: Sample read back
- **WHEN** a sample of interface 3 of `lab-sw-01` is read
- **THEN** it returns the query and run that produced it, the source `NETSCANNER::ifCounters64`, its time as both first and last seen, and the origin `observed`

#### Scenario: Mismatched device
- **WHEN** code tries to store a sample for `lab-sw-02` referencing a query sent to `lab-sw-01`
- **THEN** the store rejects it and nothing is written

#### Scenario: Mismatched run
- **WHEN** code tries to store a sample of one polling run referencing a query of another run
- **THEN** the store rejects it and nothing is written

#### Scenario: Speed changed after sampling
- **WHEN** an interface's speed in the inventory changes from 100 Mbit/s to 1 Gbit/s after some samples were taken
- **THEN** the rates of the earlier samples are still judged with 100 Mbit/s

#### Scenario: Out-of-range value
- **WHEN** a 32-bit counter in a response is above 2^32 − 1
- **THEN** that sample is rejected, the query's rejected count increases, the raw value is not stored, and the other samples of the request are stored

### Requirement: RF-07 Rates with wrap and restart handling
Rates SHALL be computed when reading, only from consecutive samples with the same selection, applying in order the rules for the interval, unknown restart, agent restart, counter discontinuity, change of counter width, then the octet rules and the error and discard rules of the design; a value SHALL be observed only when the data determine the number of counter wraps, and SHALL be inferred with evidence otherwise, flagged `unreliable` for octets; traffic SHALL be returned in bits per second, and errors and discards both as the increment in the interval and per second.

#### Scenario: Samples of different selections
- **WHEN** an interface was monitored until Tuesday, deselected, and selected again on Friday
- **THEN** no rate is computed between the last sample of Tuesday and the first sample of Friday

#### Scenario: Interval not positive
- **WHEN** two samples have the same time, or the second is earlier
- **THEN** there is no rate and the reason is `invalid_interval`

#### Scenario: 64-bit counters
- **WHEN** two samples of a 64-bit interface 300 s apart differ by 37 500 000 octets in
- **THEN** the in rate is 1 000 000 bit/s, observed, with method `counter-delta` and both samples and queries as sources

#### Scenario: 64-bit counter decrease
- **WHEN** a 64-bit counter is lower than in the previous sample and `sysUpTime` increased normally
- **THEN** there is no rate for that interval and the reason is `counter_reset`

#### Scenario: 64-bit increment above the speed
- **WHEN** a 64-bit increment is larger than the speed bound of the interval
- **THEN** the rate keeps its value, observed, with the flags `above_speed` and `unreliable`

#### Scenario: Agent restart with a lower uptime
- **WHEN** `sysUpTime` is lower than in the previous sample
- **THEN** there is no rate for that interval and the reason is `agent_restart`

#### Scenario: Agent restart with a higher uptime
- **WHEN** samples are 300 s apart and the new `sysUpTime` is higher than the previous one but equals 200 s
- **THEN** there is no rate for that interval and the reason is `agent_restart`

#### Scenario: Uptime missing
- **WHEN** either sample has no `sysUpTime`
- **THEN** there is no rate for that interval and the reason is `restart_unknown`

#### Scenario: Counter discontinuity
- **WHEN** both samples have `ifCounterDiscontinuityTime` and its value changed
- **THEN** there is no rate for that interval and the reason is `counter_discontinuity`

#### Scenario: Discontinuity not reported
- **WHEN** either sample lacks `ifCounterDiscontinuityTime`
- **THEN** the rate is computed with the other rules and carries the flag `discontinuity_unknown`

#### Scenario: Change of counter width
- **WHEN** two consecutive samples have different counter widths
- **THEN** there is no rate for that interval and the reason is `counter_width_changed`

#### Scenario: 32-bit increment determined by the speed
- **WHEN** a 32-bit octet counter of a 100 Mbit/s Ethernet interface decreases between two samples 300 s apart, and the increment modulo 2^32 is within the speed bound
- **THEN** the increment is the difference plus 2^32, and the rate is observed with method `counter32-single-wrap`

#### Scenario: Unique increment with a bound above 2^32
- **WHEN** the speed bound of a 32-bit Ethernet interface is 5 × 10^9 octets and the smallest increment compatible with both values is 10^9
- **THEN** the next possible increment, 10^9 + 2^32, exceeds the bound, so the rate is observed

#### Scenario: 32-bit increment inconsistent with the speed
- **WHEN** the smallest increment compatible with both 32-bit values is larger than the speed bound
- **THEN** the rate is inferred with method `counter32-minimum-increment` and the flags `unreliable` and `above_speed`

#### Scenario: Several wraps possible
- **WHEN** a 32-bit octet counter of a 1 Gbit/s Ethernet interface is sampled 300 s apart
- **THEN** the rate is the smallest increment compatible with both values, inferred with method `counter32-minimum-increment` and the flag `unreliable`, and its evidence holds the speed, the interface type, the interval and both raw values

#### Scenario: Speed not usable as a limit
- **WHEN** a 32-bit interface has no known speed, or its type is neither `ethernetCsmacd` nor `ieee8023adLag`
- **THEN** its octet rates are inferred with the flag `unreliable`

#### Scenario: Speed changed between samples
- **WHEN** the two samples of a pair carry different speeds
- **THEN** the larger speed is used for the bound and the point carries the flag `speed_changed`

#### Scenario: Errors and discards
- **WHEN** `ifInErrors` increases by 30 between two samples 300 s apart
- **THEN** the point returns an increment of 30 and 0.1 per second, inferred with method `counter32-minimum-increment`, without the flag `unreliable`, and with the interval and both raw values as evidence

#### Scenario: Error counter decrease
- **WHEN** an error or discard counter is lower than in the previous sample
- **THEN** that counter has no value for the interval, with reason `counter_decrease`, and the traffic rates of the same point are unaffected

#### Scenario: Interface not available between samples
- **WHEN** the samples of one selection are, in order, valid, valid, `not_available`, valid and valid
- **THEN** the first two give a rate, the third gives a gap with reason `interface_not_available`, no rate is computed between the second and the fourth, and the fourth and fifth give a rate

#### Scenario: Cycle that stored no sample
- **WHEN** the third of four cycles got no response from the device, so it stored no sample
- **THEN** the series is not broken, and the rate of the fourth sample is computed against the second over the real interval between them, with all the rules

#### Scenario: Value missing in a partial sample
- **WHEN** one sample of a pair is `partial` and lacks `ifOutOctets`
- **THEN** the out rate of that interval has no value, with reason `value_missing`, and the other counters of the point are computed

#### Scenario: Gap caused by a failed cycle
- **WHEN** a cycle got `no_response` from a device between two of its samples
- **THEN** the series shows a gap with reason `no_response`, and the rate after it is computed over the whole interval between the two samples

### Requirement: Samples after an agent restart
When a cycle detects an agent restart on a device, the system SHALL record it with its time, run and query and with the `ifName` and `ifDescr` the inventory held for each actively selected interface of the device; SHALL check it only after a discovery run has, after the restart, a complete `IF-MIB::ifTable` query of the device and, if the device has `ifXTable`, a complete `IF-MIB::ifXTable` query, by comparing those names with the copy and storing `same` or `changed` per interface; SHALL flag the interface's samples after the restart as `mapping_not_verified` until the check and as `mapping_changed` if the result is `changed`, with every rate from a flagged sample also flagged `unreliable`; and SHALL NOT delete an unverified restart through retention.

#### Scenario: Restart checked with the same names
- **WHEN** `lab-sw-01` restarted between two cycles and a later discovery run has complete `ifTable` and `ifXTable` queries in which interface 3 keeps its `ifName` and `ifDescr`
- **THEN** the result for interface 3 is `same`, and its samples after the restart are no longer flagged

#### Scenario: Restart checked with a different name
- **WHEN** after a restart the complete queries show another `ifName` for the `ifIndex` of a selected interface
- **THEN** the result for that interface is `changed`, and its samples after the restart are flagged `mapping_changed` and their rates `unreliable`

#### Scenario: Rates before the check
- **WHEN** rates are read for samples taken after a restart that has not been checked
- **THEN** they carry the flags `mapping_not_verified` and `unreliable`

#### Scenario: Discovery completed with a partial interface walk
- **WHEN** after a restart a discovery run completes but its `ifXTable` walk of the device was partial
- **THEN** the restart is not checked and later samples keep the flag

#### Scenario: Restart older than the retention period
- **WHEN** retention deletes the sample in which an unverified restart was detected
- **THEN** the restart record is kept and the flag stays on the interface's later samples

### Requirement: RNF-06 Bounded polling load
Each cycle SHALL stay within `NETSCANNER_MONITOR_MAX_DATAGRAMS`, counted as discovery counts them, SHALL use the same client instance and limits as discovery, and SHALL record as `limit_reached` the interfaces it could not query within the budget.

#### Scenario: Budget exhausted
- **WHEN** the budget left does not cover every attempt of the next request
- **THEN** that request is not sent, its interfaces and the remaining ones are recorded as `limit_reached`, and the cycle ends as completed

### Requirement: Retention of samples
The system SHALL delete samples older than `NETSCANNER_MONITOR_RETENTION`, together with the polling runs and their queries finished before that limit, and SHALL NOT delete discovery runs, their queries or any inventory data.

#### Scenario: Old samples removed
- **WHEN** retention runs with a retention of 7 days
- **THEN** samples older than 7 days, verified restarts older than that limit, and polling runs finished before it with their queries are deleted, except queries referenced by an unverified restart, and every discovery run and device is unchanged

#### Scenario: Default retention
- **WHEN** `NETSCANNER_MONITOR_RETENTION` is not set
- **THEN** the retention is 7 days

### Requirement: Polling settings validated
The polling settings SHALL have the defaults and ranges of the design (interval 300 s from 60 to 3600, 100 interfaces from 1 to 1000, 33 varbinds from 9 to 60, 2000 datagrams from 1 to 50000, retention P7D from P1D to P90D), and a service SHALL refuse to start with a value out of range, naming the setting.

#### Scenario: Interval too short
- **WHEN** the collector starts with `NETSCANNER_MONITOR_INTERVAL=10`
- **THEN** it refuses to start and names the setting, without echoing the value


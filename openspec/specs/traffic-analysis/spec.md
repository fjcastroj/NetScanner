# traffic-analysis Specification

## Purpose
Traffic estimates from sFlow samples (RF-24 to RF-27): interval aggregates per interface and top senders, receivers and protocols, scaled by each sample's own rate and inferred, observed counter samples, retention, the deviation rule computed when reading, and the coherence check of estimates against counters.
## Requirements
### Requirement: RF-25 Estimates with each sample's sampling rate
The system SHALL estimate the bytes and frames that a set of flow samples represents as the sum, over the samples, of the frame length times the sampling rate carried by that sample, and the frame count as the sum of the sampling rates. It SHALL never use a configured or assumed rate. An estimate SHALL be inferred, with the method `sflow-sample-scaling`, the number of samples it rests on, the lowest and highest sampling rates used, and its relative error at 95 % confidence, `1.96 × sqrt(V) / bytes` with `V` the sum over the samples of the sampling rate times the sampling rate minus one times the squared frame length. Interface aggregates SHALL store `V`.

#### Scenario: Samples with different rates
- **WHEN** an interval holds one sample of a 1000-byte frame at rate 100 and one of a 1500-byte frame at rate 400
- **THEN** the estimate is 700 000 bytes and 500 frames, from 2 samples with rates from 100 to 400, origin `inferred`, with `V` = 100 × 99 × 1000² + 400 × 399 × 1500² = 369 000 000 000 and a relative error of 1.96 × sqrt(V) / 700 000, about 170 %

#### Scenario: Rate changed by the agent
- **WHEN** an agent changes its sampling rate in the middle of an interval
- **THEN** each sample is scaled by its own rate and the estimate records both rates

#### Scenario: Agent reports drops
- **WHEN** flow samples report dropped samples
- **THEN** the estimate records the drops and is flagged `samples_dropped`

### Requirement: RF-24 Samples mapped to device and interface
Each accepted sample SHALL be attributed to the device of its agent and to the interfaces of that device whose `ifIndex` the sample gives: the input interface for inbound traffic and the output interface for outbound traffic. An `ifIndex` with no stored interface SHALL be kept by number, marked as not in the inventory; the values 0 and the "multiple" or "discarded" encodings SHALL NOT be attributed to an interface.

#### Scenario: Known interface
- **WHEN** a sample from `lab-sw-01` gives input `ifIndex` 524
- **THEN** its estimate counts as inbound traffic of `lab-sw-01`'s interface `ge-0/0/23`

#### Scenario: Unknown interface
- **WHEN** a sample gives an `ifIndex` that `lab-sw-01` has no interface for
- **THEN** its estimate is kept under that number, marked as not in the inventory

### Requirement: RF-26 Interval aggregates
The system SHALL store, per agent and interval of `NETSCANNER_SFLOW_INTERVAL` seconds (300 by default, between 60 and 3600): the estimated inbound and outbound bytes and frames per interface; and the `NETSCANNER_SFLOW_TOP_N` (20 by default, between 5 and 100) senders, receivers and protocols with the most estimated bytes, each with its estimate, plus one "other" bucket with the rest. A protocol SHALL be the IP protocol with, for TCP and UDP, the lower of the two ports, or the EtherType for traffic that is not IP. Raw packet headers SHALL NOT be stored.

#### Scenario: Top senders of an interval
- **WHEN** the generator's interval pattern is aggregated
- **THEN** the senders are stored in decreasing order of estimated bytes with their sample counts, and the "other" bucket holds the difference to the interval total

#### Scenario: Protocol key
- **WHEN** a sampled TCP frame goes from port 51000 to port 443
- **THEN** it counts for the protocol `tcp/443`

#### Scenario: No raw data
- **WHEN** the database is read after the lab run
- **THEN** no table holds a raw packet header, a MAC address of a sampled frame or a datagram byte

### Requirement: RF-25 RF-28 Counter samples
The interface counters of counter samples SHALL be stored as observed values of the agent's device and interface, with the time they were received and the reception record of their interval, keeping at most one counter sample per interface and interval: the last one received. Rates SHALL be derived from two consecutive counter samples of the same interface with the polling rules for 64-bit counters, and a counter that decreases SHALL give a gap with the reason `counter_decrease`, never a rate. Counter samples SHALL NOT be mixed with the estimates from flow samples.

#### Scenario: Two counter samples
- **WHEN** two counter samples of `ge-0/0/23` 60 seconds apart differ by 75 000 000 input octets
- **THEN** the input rate is 10 Mbit/s, observed, with method `counter-delta`

#### Scenario: Counter decrease
- **WHEN** a counter sample's octets are lower than the previous one's
- **THEN** that pair gives no rate and the gap reason `counter_decrease`

### Requirement: RF-28 Reception records as sources
Each aggregate and counter sample SHALL reference the reception record of its agent and interval, which holds the device, the agent address, the last UDP source address seen (recorded as unreliable, never used to identify the device), the interval, the datagrams accepted, the sequence gaps, the samples skipped and the time of the first and last datagram, so that every estimate can be traced to what was received.

#### Scenario: Tracing an estimate
- **WHEN** a sender's estimate is read
- **THEN** it gives the device, the interval and the reception record with its datagram count, sequence gaps and receive times

### Requirement: Retention of traffic data
The system SHALL delete aggregates, counter samples and reception records older than `NETSCANNER_SFLOW_RETENTION` (7 days by default, between 1 and 90 days), in batches, and SHALL never delete inventory data.

#### Scenario: Old interval
- **WHEN** an interval is older than the retention period
- **THEN** its aggregates, counter samples and reception record are deleted, and the device and its interfaces stay

### Requirement: RF-27 Basic deviations
The system SHALL report, when reading, a deviation for a sender, receiver, protocol or interface of an agent in an interval when its estimated bytes exceed `NETSCANNER_SFLOW_DEVIATION_FACTOR` (3 by default) times its mean over the previous `NETSCANNER_SFLOW_BASELINE_INTERVALS` intervals (12 by default) in which it appeared. A deviation SHALL be evaluated only when the interval rests on at least `NETSCANNER_SFLOW_MIN_SAMPLES` samples (30 by default) and the key appeared in at least `NETSCANNER_SFLOW_MIN_BASELINE` of those intervals (6 by default). A deviation SHALL be inferred, with the method `sflow-mean-deviation`, the factor, the mean, the baseline intervals used and the sample counts, and SHALL NOT be stored or sent anywhere.

#### Scenario: Spike in the lab
- **WHEN** the generator's spike interval sends ten times the usual volume for one sender after twelve regular intervals
- **THEN** a deviation is reported for that sender in that interval, with the factor, the mean and the intervals it was computed from

#### Scenario: Too few samples
- **WHEN** an interval exceeds the factor but rests on fewer samples than the minimum
- **THEN** no deviation is reported, and the reading says that the data was insufficient

#### Scenario: New key
- **WHEN** a sender appears for the first time with a large volume
- **THEN** no deviation is reported, because it has no baseline

#### Scenario: Invalid parameter
- **WHEN** `NETSCANNER_SFLOW_DEVIATION_FACTOR` is lower than 1.5 or `NETSCANNER_SFLOW_MIN_BASELINE` is greater than `NETSCANNER_SFLOW_BASELINE_INTERVALS`
- **THEN** the services do not start and the error names the setting

### Requirement: Coherence of estimates with counter samples
The system SHALL provide a read-only command, `python -m netscanner.sflow.coherence`, that compares, per device, interface, direction and interval, the estimated bytes of the interval with the increase of the matching octet counter between the stored counter samples of the previous interval and of this one, scaled to the interval length, and prints the relative error `(estimate − counter increase) / counter increase`, the number of flow samples and the expected 95 % bound `1.96 × sqrt(V) / estimate`. It SHALL also print one row per interface and direction for the whole stored range, and a summary per direction of the rows compared, the rows within the bound and the median errors. Rows without both counter samples, with a counter decrease or a zero increase SHALL be counted and left out, and rows with fewer than `NETSCANNER_SFLOW_MIN_SAMPLES` samples SHALL be printed but left out of the summary. The output SHALL identify devices, interfaces and intervals only by sequence numbers, never by name, address, `ifIndex`, time or byte count.

#### Scenario: Estimate and counters agree
- **WHEN** an interval of an interface holds estimated inbound bytes of 1 020 000 from 400 samples and the inbound counter increased by 1 000 000 over the interval
- **THEN** the check prints that row with 400 samples and a relative error of +2.0 %, labelled only as device 1, interface 1, in, interval 1

#### Scenario: Counter decrease
- **WHEN** the counter of an interface decreased between two counter samples
- **THEN** that row is counted as left out with `counter_decrease` and is not in the summary

#### Scenario: Thin interval
- **WHEN** an interval of an interface has fewer flow samples than the minimum
- **THEN** its row is printed with its samples and is left out of the summary

#### Scenario: Nothing identifying
- **WHEN** the check runs on the lab's stored data
- **THEN** no device name, address, `ifIndex`, time or byte count appears in its output


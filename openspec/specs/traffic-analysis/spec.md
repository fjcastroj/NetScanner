# traffic-analysis Specification

## Purpose
Traffic values from sFlow samples and NetFlow v5 records on one flow record model (RF-24 to RF-28): sampled values inferred and NetFlow counts observed, never added across sources; interval aggregates per interface and top senders, receivers and protocols, scaled by each sample's own rate and inferred, observed counter samples, retention, the deviation rule computed when reading, and the coherence check of estimates against counters.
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
The system SHALL store, per reception record, traffic interval of `NETSCANNER_SFLOW_INTERVAL` seconds (300 by default, between 60 and 3600) and basis: the inbound and outbound bytes and frames per interface; and the `NETSCANNER_SFLOW_TOP_N` (20 by default, between 5 and 100) senders, receivers and protocols with the most bytes, each with its value, plus one "other" bucket with the rest. For sFlow the traffic interval SHALL be the reception's interval and the basis `sampled`; for NetFlow they SHALL follow the record's time and sampling. A protocol SHALL be the IP protocol with, for TCP and UDP, the lower of the two ports, or the EtherType for traffic that is not IP, computed the same way for both sources. Raw packet headers and datagram bytes SHALL NOT be stored.

#### Scenario: Top senders of an interval
- **WHEN** the generator's interval pattern is aggregated
- **THEN** the senders are stored in decreasing order of estimated bytes with their sample counts, and the "other" bucket holds the difference to the interval total

#### Scenario: Protocol key
- **WHEN** a sampled TCP frame goes from port 51000 to port 443
- **THEN** it counts for the protocol `tcp/443`

#### Scenario: Protocol key of a NetFlow record
- **WHEN** a NetFlow v5 ICMP record carries type and code in its destination port
- **THEN** it counts for the protocol `icmp`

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
Each aggregate and counter sample SHALL reference the reception record of its device, protocol, exporter address, listen port and interval, which holds the device, the protocol (`sflow/5` or `netflow/5`), the agent or exporter address, the listen port, the attribution method, origin and evidence, the last UDP source address seen (recorded as unreliable, used to identify the device only by the NetFlow source attribution method), the interval, the datagrams accepted, the sequence gaps or lost flows, the samples, records or flows skipped, and the time of the first and last datagram, so that every value can be traced to what was received.

#### Scenario: Tracing an estimate
- **WHEN** a sender's estimate is read
- **THEN** it gives the device, the interval and the reception record with its datagram count, sequence gaps and receive times

#### Scenario: Tracing a NetFlow value
- **WHEN** an interface value of `srx-01` from NetFlow is read
- **THEN** it gives each reception record it was built from, with the attribution method `netflow-port-assignment`, the port, the lost flows and the receive times

### Requirement: Retention of traffic data
The system SHALL delete aggregates, counter samples and reception records of both protocols whose reception interval is older than `NETSCANNER_SFLOW_RETENTION` (7 days by default, between 1 and 90 days), in batches, and SHALL never delete inventory data.

#### Scenario: Old interval
- **WHEN** an interval is older than the retention period
- **THEN** its aggregates, counter samples and reception record are deleted, and the device and its interfaces stay

#### Scenario: Old NetFlow reception
- **WHEN** a NetFlow reception is older than the retention period
- **THEN** it is deleted with every aggregate row it holds, including the late parts it added to earlier traffic intervals

### Requirement: RF-27 Basic deviations
The system SHALL report, when reading, a deviation for a sender, receiver, protocol or interface of a device, per source, in an interval when its bytes exceed `NETSCANNER_SFLOW_DEVIATION_FACTOR` (3 by default) times its mean over the previous `NETSCANNER_SFLOW_BASELINE_INTERVALS` intervals (12 by default) in which it appeared for that source. A deviation SHALL be evaluated only when the key appeared in at least `NETSCANNER_SFLOW_MIN_BASELINE` of those intervals (6 by default), when the interval is not provisional and, for sampled values, when the interval rests on at least `NETSCANNER_SFLOW_MIN_SAMPLES` samples (30 by default; for sampled NetFlow, the sampled packets). Values of different sources SHALL never be combined in one series. A deviation SHALL be inferred, with the method `sflow-mean-deviation` or `netflow-mean-deviation`, the factor, the mean, the baseline intervals used and the sample counts where they apply, and SHALL NOT be stored or sent anywhere.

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

#### Scenario: Spike in the NetFlow lab
- **WHEN** the NetFlow generator's spike interval is no longer provisional and follows twelve regular intervals
- **THEN** a deviation with method `netflow-mean-deviation` is reported for the spiking sender, without a minimum-samples condition for its counted values

#### Scenario: Provisional interval
- **WHEN** the NetFlow spike interval is still provisional
- **THEN** no deviation is evaluated for it, and the reading says that the interval is provisional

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

### Requirement: Common flow record model
The aggregation, deviations, API and page SHALL work on one internal flow record model, independent of the protocol: exporter device, input and output interface, sender, receiver, IP protocol, ports, EtherType, bytes, packets, sampling rate if any, basis (`sampled` or `counted`) and time span. For a sampled record it SHALL add `bytes × rate` bytes, `packets × rate` frames and `rate × (rate − 1) × bytes² / packets` to the variance; for a counted record, its bytes and packets with no variance. sFlow SHALL give exactly the same stored values, API values and coherence output as before this change.

#### Scenario: sFlow baseline unchanged
- **WHEN** the lab generator's intervals 0 to 14, a drop pattern and the decoder test datagrams are processed after the refactor
- **THEN** the stored rows, the API responses and the coherence output equal the baseline recorded from the code before the refactor, except for fields that the test names as added

#### Scenario: sFlow tests unchanged
- **WHEN** the existing sFlow tests run after the refactor
- **THEN** they pass without any change to their expected values

### Requirement: RF-25 RF-28 Bases and origins of traffic values
Each aggregate row SHALL have one basis with a fixed origin and method, checked by the database: sFlow `sampled` (inferred, `sflow-sample-scaling`); NetFlow `sampled` (inferred, `netflow-sample-scaling`); NetFlow `counted` (observed, `netflow-exporter-count`); NetFlow `apportioned` (inferred, `netflow-uniform-apportioning`). A value read over interfaces, keys or intervals SHALL sum the parts of one source only; its origin SHALL be `observed` only when every part is observed, and its evidence SHALL list each part with its basis, method and bytes. Values of different sources SHALL never be added together.

#### Scenario: Counted and apportioned parts
- **WHEN** an interval of a `srx-01` interface holds 50 000 counted bytes and 10 000 apportioned bytes
- **THEN** its value is 60 000 bytes, origin `inferred`, with both parts and an observed share of 5/6 in its evidence

#### Scenario: Only counted parts
- **WHEN** every NetFlow record of an interval of an interface lies wholly inside it and the header declared no sampling
- **THEN** its value is `observed` with method `netflow-exporter-count` and no sampling error

#### Scenario: Device with both sources
- **WHEN** a device sends sFlow and NetFlow for the same interface
- **THEN** its interface usage lists one value per source, and no value adds both

### Requirement: Provisional NetFlow intervals
A NetFlow traffic interval SHALL be marked provisional when reading while the current time is earlier than its end plus `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` plus one interval, because active flows exported later can still add parts to it. sFlow intervals SHALL never be provisional.

#### Scenario: Recent interval
- **WHEN** the interface usage of the last 10 minutes is read with an active timeout of 1800 seconds
- **THEN** every NetFlow interval of the range is marked provisional

#### Scenario: Old interval
- **WHEN** an interval ended more than the active timeout plus one interval ago
- **THEN** it is not provisional

### Requirement: Coherence of NetFlow with SNMP counters
The coherence command SHALL accept `--source netflow --counters snmp` and compare, per device, interface, direction and non-provisional interval, the NetFlow bytes of the interval with the increase of the matching octet counter polled by SNMP, integrated from the polling rates over the interval. It SHALL print the relative error `(Ê − Ĉ) / Ĉ`, the error with 18 bytes per NetFlow packet added for Layer 2 overhead, and for sampled values the 95 % bound. It SHALL print one row per interface and direction for the whole range, and a summary per direction with the rows compared, the median errors and the share of rows within 5 % (or within the bound for sampled values). Rows without polling of the interface, with polling rates covering less than 90 % of the interval, with a counter decrease or restart, with no increase, or provisional SHALL be counted by reason and left out. The output SHALL identify devices, interfaces and intervals only by sequence numbers, never by name, address, `ifIndex`, time or byte count. Without options the command SHALL behave and print exactly as before.

#### Scenario: Counts and counters agree
- **WHEN** an interval of an interface holds 990 000 NetFlow bytes in 1 000 packets and its polled inbound counter increased by 1 000 000
- **THEN** the check prints that row with a relative error of −1.0 % and a Layer 2 corrected error of +0.8 %, labelled only as device 1, interface 1, in, interval 1

#### Scenario: Interface not polled
- **WHEN** an interface has NetFlow values but no monitored SNMP counters
- **THEN** its rows are counted as left out with `no_polling`

#### Scenario: Provisional interval
- **WHEN** the latest intervals are still provisional
- **THEN** they are counted as left out with `provisional`

#### Scenario: Nothing identifying
- **WHEN** the check runs with `--source netflow --counters snmp` on the lab's stored data
- **THEN** no device name, address, `ifIndex`, time or byte count appears in its output

#### Scenario: sFlow default unchanged
- **WHEN** the command runs without options on the lab's sFlow data
- **THEN** its output equals the output recorded before this change


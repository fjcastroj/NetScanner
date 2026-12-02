## MODIFIED Requirements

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

## ADDED Requirements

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

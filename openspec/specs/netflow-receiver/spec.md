# netflow-receiver Specification

## Purpose
NetFlow v5 input of the flow receiver (OE5, RF-23 to RF-26): its own UDP ports in the `sflow` service, a decoder tolerant to truncated, inconsistent and malformed datagrams, exporter attribution by port assignment or preserved source address (inferred, with evidence), sampling from each header, flow time placed with `sys_uptime` and spread over intervals, 16-bit interfaces, lost flows from `flow_sequence`, and its settings.
## Requirements
### Requirement: RF-23 NetFlow v5 ports
The `sflow` service SHALL also listen on the UDP ports of `NETSCANNER_NETFLOW_PORTS`: one port or one contiguous range of at most 8 ports, 2055 by default, with no other port fixed in the code. Compose SHALL publish them on `NETSCANNER_SFLOW_BIND_ADDRESS` with the same numbers inside the container. A datagram's protocol SHALL be decided by its header, never by the port it arrived on.

#### Scenario: Default ports
- **WHEN** the stack starts with the default settings
- **THEN** the `sflow` service listens on UDP 6343 and UDP 2055, both published only on the host loopback address

#### Scenario: NetFlow on the sFlow port
- **WHEN** a NetFlow v5 datagram arrives on port 6343 and that port has an exporter assignment
- **THEN** it is decoded as NetFlow v5 and attributed by that assignment

#### Scenario: Port in both settings
- **WHEN** `NETSCANNER_SFLOW_PORTS` is `6343-6344` and `NETSCANNER_NETFLOW_PORTS` is `6344`
- **THEN** no service starts, and the error names `NETSCANNER_SFLOW_PORTS`, `NETSCANNER_NETFLOW_PORTS` and port 6344

#### Scenario: Invalid NetFlow ports
- **WHEN** `NETSCANNER_NETFLOW_PORTS` is not a port or a range, holds a port outside 1024 to 65535, or a range of more than 8 ports
- **THEN** the service does not start and the error names the setting

#### Scenario: Migration documented
- **WHEN** the README is read
- **THEN** it says that a port that receives NetFlow and is in `NETSCANNER_SFLOW_PORTS` must move to `NETSCANNER_NETFLOW_PORTS`, with `NETSCANNER_NETFLOW_EXPORTERS` added for its exporter

### Requirement: Start-up log of the receiver addresses
The configuration logged at start-up SHALL NOT present the host publishing address as an address the process uses: the generic settings line SHALL leave out `sflow_bind_address` and `web_bind`, and the `sflow` service SHALL log the address it listens on inside the container and its sFlow and NetFlow ports, stating that the host publishing address is set by Compose through `NETSCANNER_SFLOW_BIND_ADDRESS` and is not known to the process. No address of the host SHALL be logged.

#### Scenario: Default start-up
- **WHEN** the `sflow` service starts with the default settings
- **THEN** its log says that it listens inside the container on 0.0.0.0 on UDP 6343 for sFlow and 2055 for NetFlow, that publishing on the host is set by Compose, and no line shows `sflow_bind_address`

#### Scenario: Other services
- **WHEN** the `api` or `collector` service logs its configuration
- **THEN** the line does not include `sflow_bind_address` or `web_bind`

### Requirement: RF-23 NetFlow v5 decoding
The decoder SHALL read the 24-byte NetFlow v5 header (version, count, `sys_uptime`, `unix_secs`, `unix_nsecs`, `flow_sequence`, engine type and id, `sampling_interval`) and `count` records of 48 bytes, keeping of each record only the source and destination addresses, the input and output `ifIndex`, packets, octets, `first`, `last`, the ports and the IP protocol. A datagram SHALL be malformed, and nothing of it aggregated, when `count` is 0 or greater than 30, or its length is not exactly `24 + 48 × count`. A record with zero packets or with fewer octets than 20 per packet SHALL be skipped and counted by reason, and the other records of the datagram used. The decoder SHALL never raise and SHALL never keep the next hop, AS numbers, masks, TCP flags or ToS.

#### Scenario: Valid datagram
- **WHEN** a datagram with three records (TCP from 192.0.2.10 port 51000 to 198.51.100.20 port 443, UDP, ICMP) is decoded
- **THEN** each record gives its addresses, interfaces, packets, octets, times and protocol, and the header gives its sequence, uptime and sampling field

#### Scenario: Truncated datagram
- **WHEN** a datagram declares 5 records and holds 4 and a half
- **THEN** it is counted as `malformed`, nothing of it is aggregated, and the service keeps running

#### Scenario: Count inconsistent with the length
- **WHEN** a datagram declares 2 records and holds 3, or declares 0 or 31 records
- **THEN** it is counted as `malformed`

#### Scenario: Record with impossible values
- **WHEN** a record has zero packets and the next record is valid
- **THEN** the first is skipped and counted as `zero_packets` on the reception record, and the second is aggregated

#### Scenario: Fields never kept
- **WHEN** the database is read after the lab run
- **THEN** no table holds a next hop, AS number, mask, TCP flag or ToS value, or a datagram byte

### Requirement: RF-24 Exporter attribution
The receiver SHALL attribute a NetFlow v5 datagram to a device first by `NETSCANNER_NETFLOW_EXPORTERS`, a list of `PORT=ADDRESS` or `FIRST-LAST=ADDRESS` that assigns listened ports to the device that holds that address in the inventory, resolved with the same rules as sFlow agent addresses (special addresses never match, ambiguity within a run, latest run wins, scope by management address) and refreshed at least every 60 seconds. Only for a port without an assignment, and only when `NETSCANNER_NETFLOW_SOURCE_ATTRIBUTION` is true (false by default), the UDP source address SHALL be used when it resolves to exactly one in-scope device, is not a default gateway of the container and is not in `NETSCANNER_NETFLOW_UNTRUSTED_SOURCES`. A datagram attributed by neither SHALL be dropped as `unknown_exporter`, and one attributed to a device outside the scope as `out_of_scope`, counted with its listen port and without storing its content or addresses. The attribution SHALL be stored on the reception record as inferred, with its method (`netflow-port-assignment` or `netflow-source-address`) and evidence (the listen port, the assigned or source address and the address row it matched).

#### Scenario: Port assigned to the lab firewall
- **WHEN** `NETSCANNER_NETFLOW_EXPORTERS` is `2055=10.99.0.13` and a NetFlow v5 datagram arrives on 2055 from the address of a container gateway
- **THEN** it is attributed to `srx-01`, and its reception record holds the method `netflow-port-assignment`, origin `inferred`, port 2055 and the address row of 10.99.0.13

#### Scenario: Unassigned port without source attribution
- **WHEN** a NetFlow v5 datagram arrives on a listened port without assignment and source attribution is off
- **THEN** it is dropped and counted as `unknown_exporter` with that port, and no address or byte of it is stored or logged

#### Scenario: Source address of a known device
- **WHEN** source attribution is on, the port has no assignment and a datagram arrives from 10.99.0.13 on the lab network
- **THEN** it is attributed to `srx-01` with the method `netflow-source-address`

#### Scenario: Source address rewritten to a gateway
- **WHEN** source attribution is on and a datagram arrives with the container's default gateway as source address, even if an inventoried device holds that address
- **THEN** it is not attributed by its source and is dropped as `unknown_exporter`

#### Scenario: Assigned address not in the inventory
- **WHEN** a port is assigned to 192.0.2.99, which no device holds, or to an address two devices reported in the same run
- **THEN** datagrams on that port are dropped as `unknown_exporter`, and the receiver status shows the assignment as `unknown` or `ambiguous`

#### Scenario: Assigned device outside the scope
- **WHEN** the allowed ranges no longer include the management address of the assigned device
- **THEN** datagrams on that port are dropped as `out_of_scope` within 60 seconds

#### Scenario: Invalid assignment
- **WHEN** `NETSCANNER_NETFLOW_EXPORTERS` assigns a port no setting listens on, assigns a port twice, or gives something other than an IP address
- **THEN** the service does not start and the error names the setting

### Requirement: RNF-04 Bounded NetFlow intake
NetFlow v5 datagrams SHALL go through the size and total rate limits of the receiver before decoding and, once attributed, through `NETSCANNER_SFLOW_MAX_RATE_PER_AGENT` per exporter device (`rate_limited`). The key limit per reception SHALL count keys across all traffic intervals of that reception.

#### Scenario: Flood on an assigned port
- **WHEN** the device of an assigned port sends twice its allowed rate for 10 seconds
- **THEN** the excess is counted as `rate_limited`, and sFlow datagrams of other agents are accepted normally

### Requirement: RF-25 Sampling from the NetFlow header
The receiver SHALL read the sampling mode (upper 2 bits) and interval N (lower 14 bits) of each datagram's `sampling_interval`. With N of 0 or 1, the records' octets and packets SHALL be taken as counted by the device (basis `counted`). With N of 2 or more, they SHALL be scaled by N (basis `sampled`, inferred, method `netflow-sample-scaling`), with the variance term `N × (N − 1) × octets² / packets` per record, and the aggregate SHALL keep the lowest and highest N used. A mode of 0 or 3 with N of 2 or more SHALL be treated as sampled and counted as `sampling_mode_unknown` on the reception record. No configured or assumed rate SHALL be used.

#### Scenario: Unsampled header
- **WHEN** a datagram with sampling field 0 holds a record of 10 packets and 8 000 octets lying wholly inside one interval
- **THEN** that interval counts 8 000 bytes and 10 packets for the record, basis `counted`, origin `observed`, method `netflow-exporter-count`

#### Scenario: Sampled header
- **WHEN** a datagram with mode 1 and interval 100 holds a record of 2 packets and 3 000 octets lying wholly inside one interval
- **THEN** that interval estimates 300 000 bytes and 200 frames, basis `sampled`, origin `inferred`, with variance 100 × 99 × 3 000² / 2 and the rate 100

#### Scenario: Rate changed between datagrams
- **WHEN** an exporter's datagrams in one interval carry intervals 100 and 200
- **THEN** each record is scaled by its own datagram's interval and the aggregate records both rates

#### Scenario: Reserved mode
- **WHEN** a datagram has mode 3 and interval 50
- **THEN** its records are scaled by 50 and the reception counts `sampling_mode_unknown`

### Requirement: RF-26 Flow time and apportioning
The receiver SHALL convert a record's `first` and `last` to wall time as the receive time minus `(sys_uptime − x) mod 2³²` milliseconds, and SHALL store the largest absolute difference between `unix_secs`/`unix_nsecs` and the receive time of the interval as the exporter's clock offset. A record SHALL be placed in the interval that holds its whole span, or, when its span crosses interval boundaries, spread over those intervals in proportion to the overlap, with the parts adding up exactly to the record's octets and packets, as basis `apportioned` (inferred, method `netflow-uniform-apportioning`) for unsampled records. A record whose `last` lies before its `first` or more than 2 seconds after the export time SHALL be placed whole in the export interval as `apportioned` and counted as `flow_time_invalid`; a record longer than `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` plus 60 seconds SHALL be counted as `flow_span_exceeded` and its part before that bound placed in the earliest interval within it.

#### Scenario: Flow inside one interval
- **WHEN** an unsampled record lasts from 10 to 40 seconds after the start of an interval of 60 seconds
- **THEN** all its octets go to that interval as `counted`

#### Scenario: Flow across a boundary
- **WHEN** an unsampled record of 9 000 octets lasts from 30 seconds before an interval boundary to 60 seconds after it
- **THEN** 3 000 octets go to the earlier interval and 6 000 to the later one, both as `apportioned`, inferred

#### Scenario: Late part of an earlier interval
- **WHEN** a record exported in the interval starting at 10:05 has part of its span in the interval starting at 10:00, which was already stored
- **THEN** the part is stored as a row of the 10:05 reception that points to the 10:00 traffic interval, and no stored row is changed

#### Scenario: Uptime wrap
- **WHEN** `sys_uptime` has wrapped past 2³² milliseconds since the record's `first`
- **THEN** the record's wall times are computed with the modular difference and it is placed normally

#### Scenario: Flow ending in the future
- **WHEN** a record's `last` lies 30 seconds after the datagram's `sys_uptime`
- **THEN** it is placed whole in the export interval as `apportioned` and counted as `flow_time_invalid`

#### Scenario: Exporter clock off
- **WHEN** an exporter's `unix_secs` is 120 seconds ahead of the receive time
- **THEN** the flows are placed by the receive time and `sys_uptime`, and the reception record holds a clock offset of 120 000 ms

### Requirement: RF-24 NetFlow interfaces
The 16-bit input and output `ifIndex` of a record SHALL be matched with the interfaces of the attributed device: the input interface counts the record as inbound and the output interface as outbound. The value 0 SHALL NOT be attributed to an interface, and a value without a stored interface SHALL be kept by number, marked as not in the inventory.

#### Scenario: Known interface of the lab firewall
- **WHEN** a record attributed to `srx-01` has an input `ifIndex` that `srx-01` holds in the inventory
- **THEN** its bytes count as inbound traffic of that interface

#### Scenario: Interface zero
- **WHEN** a record has output `ifIndex` 0
- **THEN** it adds no outbound traffic to any interface, and still counts for the top senders, receivers and protocols

#### Scenario: Unknown interface
- **WHEN** a record has an input `ifIndex` that the device has no interface for
- **THEN** its bytes are kept under that number, marked as not in the inventory

### Requirement: RF-23 Lost flows
The receiver SHALL track, per device, listen port, engine type and engine id, the expected `flow_sequence` of the next datagram as the last one plus its `count`, modulo 2³². A forward difference up to 1 000 000 SHALL be added to the reception record's lost flows; a backward difference up to 10 000 SHALL be counted as `out_of_order`; a larger jump or a decrease of `sys_uptime` SHALL be counted as an exporter restart without losses. The aggregates of a reception with lost flows SHALL carry the flag `flows_lost`.

#### Scenario: One datagram lost
- **WHEN** the lab generator withholds one datagram of 30 records between two that arrive
- **THEN** the reception record counts 30 lost flows and its aggregates carry `flows_lost`

#### Scenario: Exporter restart
- **WHEN** an exporter's `sys_uptime` decreases and its sequence starts again near 0
- **THEN** an exporter restart is counted and no flows are counted as lost

#### Scenario: Reordered datagram
- **WHEN** a datagram arrives after the one that followed it
- **THEN** it is counted as `out_of_order`, its records are aggregated, and no loss is counted

### Requirement: NetFlow settings
The settings `NETSCANNER_NETFLOW_PORTS` (default 2055), `NETSCANNER_NETFLOW_EXPORTERS` (empty by default), `NETSCANNER_NETFLOW_SOURCE_ATTRIBUTION` (false by default), `NETSCANNER_NETFLOW_UNTRUSTED_SOURCES` (empty by default, addresses and ranges) and `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` (1800 seconds by default, between 60 and 3600) SHALL be validated when the services start, SHALL appear in `.env.example` with documentation values only, and the error of an invalid one SHALL name the setting without echoing any address it holds; a port in both port settings SHALL be named with the port number.

#### Scenario: Active timeout out of range
- **WHEN** `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` is 30
- **THEN** the services do not start and the error names the setting

#### Scenario: Example file
- **WHEN** `.env.example` is checked
- **THEN** it documents every NetFlow setting with values from the lab or documentation ranges only, and the confidentiality check passes


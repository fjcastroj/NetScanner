## MODIFIED Requirements

### Requirement: RF-23 sFlow receiver service
The system SHALL receive sFlow in a service of its own, `sflow`, separate from the SNMP collector and the API, listening on the UDP ports of `NETSCANNER_SFLOW_PORTS`: one port or one contiguous range of at most 8 ports, 6343 by default, with no other port fixed in the code. The same setting SHALL give the ports the container listens on and the ports Compose publishes, on the host address `NETSCANNER_SFLOW_BIND_ADDRESS` (127.0.0.1 by default). The service SHALL keep running when any datagram is malformed, SHALL survive a temporary loss of the database by keeping the current intervals in memory, and SHALL send nothing to the network.

#### Scenario: Service started with the defaults
- **WHEN** the stack starts with the default settings
- **THEN** the `sflow` service is healthy and listens on UDP 6343, published only on the host loopback address

#### Scenario: Another port
- **WHEN** `NETSCANNER_SFLOW_PORTS` is 6400
- **THEN** the service listens for sFlow on UDP 6400 only, Compose publishes UDP 6400 for sFlow only, and nothing listens on 6343

#### Scenario: A range of ports
- **WHEN** `NETSCANNER_SFLOW_PORTS` is `6343-6344`
- **THEN** the service listens on both ports and Compose publishes both, and datagrams are accepted on either

#### Scenario: Invalid ports
- **WHEN** `NETSCANNER_SFLOW_PORTS` is not a port or a range, holds a port outside 1024 to 65535, or a range of more than 8 ports
- **THEN** the service does not start and the error names the setting

#### Scenario: Malformed datagram
- **WHEN** a datagram is truncated in the middle of a sample
- **THEN** it is counted as `malformed`, the service keeps running and the next valid datagram is processed

#### Scenario: Database unavailable
- **WHEN** the database is unavailable at the end of an interval
- **THEN** the service keeps that interval in memory and retries, and counts the intervals it has to discard beyond its memory bound with the reason `store_unavailable`

#### Scenario: Collector stopped
- **WHEN** the `collector` service is stopped
- **THEN** the `sflow` service keeps receiving and storing aggregates

### Requirement: Other flow protocols recognised and dropped
The receiver SHALL recognise by their headers NetFlow v5, NetFlow v9, IPFIX and sFlow versions other than 5. NetFlow v5 SHALL be recognised by a first 16-bit word of 5 and a length of at least 24 bytes, and SHALL be handed to the NetFlow v5 path, whose decoder decides whether it is malformed. NetFlow v9, IPFIX and sFlow versions other than 5 SHALL be dropped with the reason `other_protocol`, counted per protocol and version (`netflow/9`, `ipfix/10`, `sflow/2`, `sflow/4`), without storing their content or addresses. A datagram that matches no known header SHALL be counted as `other_protocol` with `unknown`.

#### Scenario: NetFlow v9 on the sFlow port
- **WHEN** a NetFlow v9 export packet arrives
- **THEN** it is counted as `other_protocol` with `netflow/9`, and nothing of it is decoded further or stored

#### Scenario: IPFIX
- **WHEN** an IPFIX message whose length field equals the datagram length arrives
- **THEN** it is counted as `other_protocol` with `ipfix/10`

#### Scenario: sFlow version 4
- **WHEN** an sFlow datagram with version 4 arrives
- **THEN** it is counted as `other_protocol` with `sflow/4`

#### Scenario: Unrecognised content
- **WHEN** a datagram holds the text `NETSCANNER-TEST`
- **THEN** it is counted as `other_protocol` with `unknown`

#### Scenario: NetFlow v5 is no longer dropped as another protocol
- **WHEN** a NetFlow v5 datagram arrives on a port assigned to an inventoried device
- **THEN** it is decoded and aggregated, and no `other_protocol` drop with `netflow/5` is counted

#### Scenario: Truncated NetFlow v5
- **WHEN** a NetFlow v5 datagram whose length does not match its record count arrives on an assigned port
- **THEN** it is counted as `malformed` with the protocol `netflow/5`, not as `other_protocol` with `unknown`

### Requirement: RF-23 Drop and decode counts
The receiver SHALL record, per interval, the count of accepted datagrams per agent or exporter, and the count of dropped datagrams per reason (`too_large`, `rate_limited`, `malformed`, `other_protocol`, `unknown_agent`, `ambiguous_agent`, `unknown_exporter`, `out_of_scope`), per protocol label where the protocol is known, and per listen port. It SHALL also record the count of skipped samples, records and flows per reason. It SHALL NOT log a datagram's content or any address of a dropped datagram, and its warnings about drops SHALL be rate limited.

#### Scenario: Status after the lab run
- **WHEN** the receiver status is read after the generator sent for two intervals, one datagram with an unknown agent and one NetFlow v9 packet arrived
- **THEN** it shows the datagrams accepted from `lab-sw-01`, one `unknown_agent` drop and one `other_protocol` drop for `netflow/9`, without any address of the dropped datagrams

#### Scenario: NetFlow drops per port
- **WHEN** NetFlow v5 datagrams arrive on an unassigned port 2056 with source attribution off
- **THEN** the status shows `unknown_exporter` drops with protocol `netflow/5` and port 2056, without any address

## ADDED Requirements

### Requirement: RNF-03 sFlow on a port assigned to another device
An sFlow v5 datagram SHALL always be attributed by its agent address, whatever the port it arrives on. When it arrives on a port that `NETSCANNER_NETFLOW_EXPORTERS` assigns to another device, it SHALL be accepted for its agent's device, and that device's reception record SHALL count it as `assignment_mismatch` with the port, shown in the receiver status. A port assignment SHALL never make an sFlow datagram with an unknown agent acceptable.

#### Scenario: Agent of another device on an assigned port
- **WHEN** port 2055 is assigned to 10.99.0.13 and an sFlow datagram with agent address 10.99.0.2 arrives on 2055
- **THEN** it is accepted and attributed to `lab-sw-01`, and the receiver status shows one `assignment_mismatch` on port 2055

#### Scenario: Unknown agent on an assigned port
- **WHEN** an sFlow datagram with agent address 192.0.2.99 arrives on port 2055, which is assigned to 10.99.0.13
- **THEN** it is dropped as `unknown_agent`

#### Scenario: Agent of the assigned device
- **WHEN** an sFlow datagram with agent address 10.99.0.13 arrives on port 2055, which is assigned to 10.99.0.13
- **THEN** it is accepted for `srx-01` and no mismatch is counted

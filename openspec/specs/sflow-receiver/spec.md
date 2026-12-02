# sflow-receiver Specification

## Purpose
The sFlow v5 receiver (OE5, RF-23): a separate service on configurable UDP ports that accepts datagrams by the agent address of an inventoried device in scope, hands NetFlow v5 to its own path (netflow-receiver), recognises and drops other flow protocols, decodes sFlow v5 with bounds checks and counts every drop without keeping its content.
## Requirements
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

### Requirement: RNF-03 Accepted agents
The receiver SHALL accept a datagram only when the agent address in its sFlow header matches one of the addresses the inventory holds for a device: its management address or any address of its own IP address table stored by discovery. Loopback, link-local, unspecified and multicast addresses SHALL NOT match any device. An address that two devices reported in the same discovery run SHALL be dropped as `ambiguous_agent`; an address reported by several devices in different runs SHALL belong to the device of the most recent run. The device SHALL be in scope: at least one of its management addresses inside the allowed ranges and outside the exclusions of the current discovery settings. Other datagrams SHALL be dropped and counted by reason, `unknown_agent`, `ambiguous_agent` or `out_of_scope`, without storing their content or their addresses. The UDP source address SHALL NOT decide acceptance: it SHALL be recorded in the reception record only as an unreliable value, because port publishing may rewrite it. The map of agent addresses SHALL be refreshed from the database at least every 60 seconds.

#### Scenario: Lab switch
- **WHEN** the generator sends with agent address 10.99.0.2 after the lab run
- **THEN** the datagram is accepted and attributed to `lab-sw-01`

#### Scenario: Agent address from the address table
- **WHEN** a device was discovered through its management address and its address table holds another address, 192.0.2.1, and a datagram carries 192.0.2.1 as agent address
- **THEN** the datagram is accepted and attributed to that device, even if 192.0.2.1 is outside the allowed ranges, as long as the management address is inside them

#### Scenario: Source rewritten by the container runtime
- **WHEN** a datagram with agent address 10.99.0.2 arrives with the source address of a container network gateway
- **THEN** it is accepted and attributed to `lab-sw-01`, and the reception record keeps the gateway address marked as unreliable

#### Scenario: Unknown agent
- **WHEN** a datagram carries the agent address 192.0.2.99, which is not an address of any device
- **THEN** it is dropped and counted as `unknown_agent`, and neither 192.0.2.99, its source address nor any byte of the datagram is stored or logged

#### Scenario: Agent address not among the device's addresses
- **WHEN** a real device's agent announces an address that discovery did not store for it
- **THEN** its datagrams are dropped as `unknown_agent` and counted, and the receiver status shows that count

#### Scenario: Special agent address
- **WHEN** a datagram carries the agent address 127.0.0.1, which the address tables of several devices hold
- **THEN** it is dropped as `unknown_agent`

#### Scenario: Address held by two devices
- **WHEN** two devices reported the address 192.0.2.7 in the same discovery run and a datagram carries it as agent address
- **THEN** it is dropped and counted as `ambiguous_agent`, and attributed to neither

#### Scenario: Address moved to another device
- **WHEN** an address was reported by one device in an earlier run and by another device in the latest run
- **THEN** datagrams with that agent address are attributed to the device of the latest run

#### Scenario: Device outside the scope
- **WHEN** the allowed ranges no longer include an inventoried device's management address
- **THEN** datagrams with any of its agent addresses are dropped as `out_of_scope` within 60 seconds

#### Scenario: Agent address of a known device from an unexpected sender
- **WHEN** any sender puts `lab-sw-01`'s address in the agent field
- **THEN** the datagram is accepted as `lab-sw-01`'s, because sFlow has no authentication, which the documentation states

### Requirement: RNF-04 Bounded intake
The receiver SHALL drop, before decoding, datagrams larger than `NETSCANNER_SFLOW_MAX_DATAGRAM_BYTES` (`too_large`) and datagrams beyond `NETSCANNER_SFLOW_MAX_RATE` per second in total (`rate_limited`); after reading the agent address, datagrams beyond `NETSCANNER_SFLOW_MAX_RATE_PER_AGENT` per second for that agent (`rate_limited`). It SHALL bound the distinct senders, receivers and protocols it keeps per agent and interval, adding the rest to the "other" bucket.

#### Scenario: Flood from one agent
- **WHEN** an accepted agent sends twice its allowed rate for 10 seconds
- **THEN** the excess is counted as `rate_limited`, and datagrams of other agents are accepted normally, even when all arrive from the same rewritten source address

#### Scenario: Oversized datagram
- **WHEN** a datagram is larger than the size limit
- **THEN** it is counted as `too_large` and not decoded

#### Scenario: Too many distinct senders
- **WHEN** an agent reports more distinct senders in an interval than the bound
- **THEN** the senders beyond the bound are added to "other", and the interval records that the bound was reached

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

### Requirement: RF-23 sFlow v5 decoding
The decoder SHALL read the sFlow v5 datagram header (IPv4 and IPv6 agent addresses), flow samples and expanded flow samples with their sampling rate, sample pool, drops and input and output interfaces, raw packet header records with Ethernet, 802.1Q VLAN, IPv4, IPv6, TCP, UDP and ICMP, and generic interface counter samples. Every length SHALL be checked against the remaining bytes. Unknown sample types, record types and protocols SHALL be counted and skipped by their declared length.

#### Scenario: Valid datagram
- **WHEN** a datagram with two flow samples (IPv4 and TCP, IPv6 and UDP) and one counter sample is decoded
- **THEN** each flow sample gives its sampling rate, interfaces, frame length, addresses and protocol, and the counter sample gives the interface's counters

#### Scenario: Unknown sample type
- **WHEN** a datagram holds a sample of an unknown type followed by a known flow sample
- **THEN** the unknown sample is skipped and counted as `unknown_sample`, and the flow sample is decoded

#### Scenario: Truncated or inconsistent lengths
- **WHEN** a sample or record declares a length beyond the end of the datagram, or a header is shorter than its protocol requires
- **THEN** the datagram is counted as `malformed` and nothing of it is aggregated

#### Scenario: Datagram without samples
- **WHEN** an accepted datagram holds zero samples
- **THEN** it counts as received for its agent and adds no traffic

#### Scenario: Agent that stops sending
- **WHEN** an accepted agent sends nothing during an interval
- **THEN** no aggregate is stored for it in that interval, and the reading tells "no data" apart from "zero traffic"

#### Scenario: Sequence gap
- **WHEN** an agent's datagram sequence numbers skip values
- **THEN** the number of missing datagrams is recorded in the agent's interval reception record

### Requirement: RF-23 Drop and decode counts
The receiver SHALL record, per interval, the count of accepted datagrams per agent or exporter, and the count of dropped datagrams per reason (`too_large`, `rate_limited`, `malformed`, `other_protocol`, `unknown_agent`, `ambiguous_agent`, `unknown_exporter`, `out_of_scope`), per protocol label where the protocol is known, and per listen port. It SHALL also record the count of skipped samples, records and flows per reason. It SHALL NOT log a datagram's content or any address of a dropped datagram, and its warnings about drops SHALL be rate limited.

#### Scenario: Status after the lab run
- **WHEN** the receiver status is read after the generator sent for two intervals, one datagram with an unknown agent and one NetFlow v9 packet arrived
- **THEN** it shows the datagrams accepted from `lab-sw-01`, one `unknown_agent` drop and one `other_protocol` drop for `netflow/9`, without any address of the dropped datagrams

#### Scenario: NetFlow drops per port
- **WHEN** NetFlow v5 datagrams arrive on an unassigned port 2056 with source attribution off
- **THEN** the status shows `unknown_exporter` drops with protocol `netflow/5` and port 2056, without any address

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


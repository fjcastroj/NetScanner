## ADDED Requirements

### Requirement: Synthetic NetFlow v5 in the lab
The lab SHALL include a synthetic NetFlow v5 generator, marked as synthetic in the manifest, built from the same image as the sFlow generator, that sends datagrams to the `sflow` service from `lab-srx-01`'s address 10.99.0.13 on a port assigned to that address and, optionally, on an unassigned port where the lab enables source attribution. Its pattern SHALL be produced by code in the repository so that the tests can compute every expected value exactly: fixed flows between documentation addresses through two `ifIndex` values that `srx-01` holds, flows wholly inside an interval and flows across interval boundaries, TCP, UDP and ICMP, one spike interval after a configurable number of regular intervals, one datagram withheld every configurable number of datagrams, and an unsampled header by default or a header with mode 1 and a configurable interval. `srx-01`'s SNMP data SHALL NOT be modified.

#### Scenario: Generator in Compose
- **WHEN** the lab override starts the stack
- **THEN** the NetFlow generator sends from 10.99.0.13 to the `sflow` service on the lab network, and its datagrams are attributed to `srx-01` once the lab discovery has stored it

#### Scenario: Expected values
- **WHEN** the tests feed the generator's datagrams for three intervals to the decoder and the aggregator
- **THEN** the counted and apportioned parts, the lost flows and the top senders equal the values computed from the pattern

#### Scenario: Sampled header
- **WHEN** the generator runs with a sampling interval of 100
- **THEN** every value is scaled by 100, marked `sampled` and inferred, with the variance computed from the pattern

#### Scenario: Synthetic addresses only
- **WHEN** the generator's pattern is checked
- **THEN** every flow address is in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24 and the confidentiality check passes

#### Scenario: Decoder test datagrams
- **WHEN** the NetFlow v5 decoder tests run
- **THEN** they use datagrams built by the generator's code: valid ones, truncated ones, ones whose count does not match the length, ones with count 0 and 31, ones with trailing bytes, ones with impossible records and ones with sequence gaps, and the same code writes the synthetic pcap files of the census tests

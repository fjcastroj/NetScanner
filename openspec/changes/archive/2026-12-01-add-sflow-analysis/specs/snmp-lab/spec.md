## ADDED Requirements

### Requirement: Synthetic sFlow in the lab
The lab SHALL include a synthetic sFlow v5 generator, marked as synthetic in the manifest, that sends datagrams to the `sflow` service from `lab-sw-01`'s address 10.99.0.2 with agent address 10.99.0.2, following a known pattern of documentation addresses: fixed senders, receivers and protocols, flow samples whose sampling rates alternate between two values, counter samples for two interfaces of `lab-sw-01`, and one spike interval after a configurable number of regular intervals. The pattern SHALL be produced by code in the repository, so that the tests can compute the expected aggregates exactly. No real capture SHALL be used, and `srx-01`'s data SHALL NOT be modified.

#### Scenario: Generator in Compose
- **WHEN** the lab override starts the stack
- **THEN** the generator sends from 10.99.0.2 to the `sflow` service on the lab network, and its datagrams are accepted once the lab discovery has stored `lab-sw-01`

#### Scenario: Expected aggregates
- **WHEN** the tests feed the generator's datagrams for one interval to the decoder and the aggregator
- **THEN** the stored estimates equal the values computed from the pattern, with each sample scaled by its own sampling rate

#### Scenario: Deviation provoked
- **WHEN** the generator reaches its spike interval
- **THEN** the spiking sender exceeds the deviation factor over its baseline with more than the minimum samples

#### Scenario: Synthetic addresses only
- **WHEN** the generator's pattern is checked
- **THEN** every sampled address is in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24, every MAC address is locally administered, and the confidentiality check passes

#### Scenario: Decoder test datagrams
- **WHEN** the decoder tests run
- **THEN** they use datagrams built by the generator's code: valid ones, truncated ones, ones with inconsistent lengths, ones with version 4, ones with unknown sample and record types, ones with an unknown agent address, and synthetic NetFlow v5, NetFlow v9 and IPFIX headers; the same code writes the synthetic pcap files of the flow census tests

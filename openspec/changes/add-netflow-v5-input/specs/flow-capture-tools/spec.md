## MODIFIED Requirements

### Requirement: Census of flow datagrams in a capture
The repository SHALL include a standalone command, `scripts/flow_census.py`, that uses only the Python standard library and no NetScanner package, reads one or more classic pcap files (both byte orders, microsecond and nanosecond timestamps; link types Ethernet, Linux cooked v1 and v2, and raw IP) given on the command line, and prints only counts: UDP datagrams in total, datagrams per protocol and version detected by their header (`sflow/5`, `sflow/4`, `sflow/2`, `netflow/5`, `netflow/9`, `ipfix/10`, `unknown`), for sFlow v5 the number of flow samples, expanded flow samples, counter samples, expanded counter samples and samples of other types, and of malformed datagrams, and for NetFlow v5 the number of records, malformed datagrams, invalid records, lost flows, out-of-order datagrams and exporter restarts, and the number of datagrams per sampling mode and interval for at most 8 distinct pairs, with the rest added up. It SHALL NOT print, store or send any address, port, agent, exporter, engine, interface number, timestamp or payload byte, and SHALL NOT open any network socket.

#### Scenario: Synthetic capture with several protocols
- **WHEN** the census reads a synthetic pcap with three sFlow v5 datagrams of the lab generator, one NetFlow v5, one NetFlow v9 and one IPFIX packet
- **THEN** it prints 6 UDP datagrams, 3 `sflow/5`, 1 `netflow/5`, 1 `netflow/9` and 1 `ipfix/10`, the flow and counter sample counts of the three sFlow datagrams, and the record count of the NetFlow v5 datagram

#### Scenario: NetFlow v5 records, sampling and losses
- **WHEN** the census reads a synthetic pcap of the NetFlow generator with one datagram withheld, half of the datagrams unsampled and half with mode 1 and interval 100
- **THEN** it prints the records, the lost flows of the withheld datagram, and one line per sampling mode and interval with its datagram count

#### Scenario: Malformed NetFlow v5
- **WHEN** a NetFlow v5 datagram is truncated or its count does not match its length
- **THEN** it is counted as `netflow/5` and as a malformed NetFlow v5 datagram, and its records are not counted

#### Scenario: Nothing identifying in the output
- **WHEN** the census reads a synthetic pcap whose datagrams carry documentation addresses and ports
- **THEN** none of those addresses, ports, engine ids or payload bytes appears in its output

#### Scenario: Linux cooked capture
- **WHEN** the census reads a pcap of link type Linux cooked v2, as tcpdump writes with `-i any`
- **THEN** it counts the same datagrams as from the equivalent Ethernet capture

#### Scenario: Malformed or truncated input
- **WHEN** a pcap is truncated in the middle of a record, a datagram is truncated in the middle of an sFlow sample, or a packet is not UDP
- **THEN** the census counts the truncated record, the malformed sFlow datagram or the non-UDP packet, keeps going, and exits with code 0

#### Scenario: Unsupported file
- **WHEN** the file is pcapng or not a capture
- **THEN** the census prints that the format is not supported, without any content of the file, and exits with code 2

#### Scenario: Fragmented datagram
- **WHEN** a UDP datagram is split into IP fragments
- **THEN** the census counts it as fragmented and does not classify it, because only the first fragment holds the header

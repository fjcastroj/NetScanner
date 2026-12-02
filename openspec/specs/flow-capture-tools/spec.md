# flow-capture-tools Specification

## Purpose
Standalone tools, standard library only, to check a flow capture without reading its content: a census that prints counts per protocol, version and sample type, and a replay of the UDP payloads to a loopback port with the original timing.
## Requirements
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

### Requirement: Replay of flow datagrams from a capture
The repository SHALL include a standalone command, `scripts/flow_replay.py`, that uses only the Python standard library and no NetScanner package, reads the classic pcap files given on the command line in the order of their first timestamps, and sends the UDP payload of each complete datagram, unchanged, to the address and port given with `--target`, keeping the original time between datagrams. The target SHALL be a loopback address; any other SHALL be refused before any file is read. A `--speed` factor between 1 and 1000 SHALL be accepted for tests, and any value other than 1 SHALL be reported as not valid for the coherence check. It SHALL print only counts and durations, never an address, port, timestamp or payload byte, and SHALL exit with 0 when every datagram was sent, 1 when a send failed, and 2 for a refused target or an unsupported file.

#### Scenario: Replay of a synthetic capture
- **WHEN** a synthetic pcap with five sFlow datagrams 0.5 seconds apart is replayed to a UDP socket on 127.0.0.1
- **THEN** the socket receives the five payloads byte for byte in order, the sends are scheduled 0.5 seconds apart, and the tool prints 5 datagrams sent and exits with code 0

#### Scenario: Accelerated replay
- **WHEN** the same capture is replayed with `--speed 10`
- **THEN** the sends are scheduled 0.05 seconds apart, and the output says that the timing is not the original one

#### Scenario: Non-loopback target
- **WHEN** `--target` is 192.0.2.10:6343
- **THEN** the tool exits with code 2 without reading any file or sending anything

#### Scenario: Packets that cannot be replayed
- **WHEN** the capture holds a non-UDP packet, an IP fragment and a truncated record
- **THEN** none of them is sent, each is counted by reason, and the complete datagrams are sent

#### Scenario: Nothing identifying in the output
- **WHEN** a synthetic capture with documentation addresses and ports is replayed
- **THEN** none of those addresses, ports, timestamps or payload bytes appears in the output

#### Scenario: Nothing listening
- **WHEN** nothing listens on the target port
- **THEN** the send errors are counted, the replay goes on to the end, and the tool exits with code 1


# flow-capture-tools Specification

## Purpose
Standalone tools, standard library only, to check a flow capture without reading its content: a census that prints counts per protocol, version and sample type, and a replay of the UDP payloads to a loopback port with the original timing.
## Requirements
### Requirement: Census of flow datagrams in a capture
The repository SHALL include a standalone command, `scripts/flow_census.py`, that uses only the Python standard library and no NetScanner package, reads one or more classic pcap files (both byte orders, microsecond and nanosecond timestamps; link types Ethernet, Linux cooked v1 and v2, and raw IP) given on the command line, and prints only counts: UDP datagrams in total, datagrams per protocol and version detected by their header (`sflow/5`, `sflow/4`, `sflow/2`, `netflow/5`, `netflow/9`, `ipfix/10`, `unknown`), for sFlow v5 the number of flow samples, expanded flow samples, counter samples, expanded counter samples and samples of other types, and of malformed datagrams, and for NetFlow v5 the number of records, malformed datagrams, invalid records, lost flows, out-of-order datagrams and exporter restarts, and the number of datagrams per sampling mode and interval for at most 8 distinct pairs, with the rest added up. The NetFlow v5 lost flows, out-of-order datagrams and exporter restarts of these lines SHALL keep following the receiver's rule with sequences keyed by engine type and engine id across all files, as the receiver counts them after the capture is replayed to one port. After these lines, the census SHALL print the NetFlow v5 sequence diagnostic, compact by default and complete with the option `--detail`, whose values are numbers, codes from a closed vocabulary or named numeric fields. It SHALL NOT print, store or send any address, port, agent, exporter, engine, interface number, sampling value of a subsequence, file name or path, timestamp, payload byte or payload digest, in its output or in any error message, and SHALL NOT open any network socket. Addresses and ports MAY be read from the capture only as in-memory keys of the diagnostic. Error messages SHALL name a file only by its position on the command line. It SHALL exit with code 0 when it counted, also with truncated or malformed data, 2 for a usage error or an unsupported, missing or unreadable file, and 3 for an internal error.

#### Scenario: Synthetic capture with several protocols
- **WHEN** the census reads a synthetic pcap with three sFlow v5 datagrams of the lab generator, one NetFlow v5, one NetFlow v9 and one IPFIX packet
- **THEN** it prints 6 UDP datagrams, 3 `sflow/5`, 1 `netflow/5`, 1 `netflow/9` and 1 `ipfix/10`, the flow and counter sample counts of the three sFlow datagrams, and the record count of the NetFlow v5 datagram

#### Scenario: NetFlow v5 records, sampling and losses
- **WHEN** the census reads a synthetic pcap of the NetFlow generator with one datagram withheld, half of the datagrams unsampled and half with mode 1 and interval 100
- **THEN** it prints the records, the lost flows of the withheld datagram, and one line per sampling mode and interval with its datagram count

#### Scenario: Existing NetFlow lines unchanged by the diagnostic
- **WHEN** the census reads the synthetic captures of the existing NetFlow v5 tests, with and without `--detail`
- **THEN** the lines that existed before the diagnostic keep the same labels, values and order, and they still agree with the receiver's sequence tracker on the same datagrams

#### Scenario: Malformed NetFlow v5
- **WHEN** a NetFlow v5 datagram is truncated or its count does not match its length
- **THEN** it is counted as `netflow/5` and as a malformed NetFlow v5 datagram, its records are not counted, and it takes no part in the sequence diagnostic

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
- **THEN** the census prints that the file at that position is not supported, without any content, name or path of the file, and exits with code 2

#### Scenario: Internal error
- **WHEN** an unexpected exception occurs while a capture is read
- **THEN** the census prints only a fixed internal error message, without a traceback, a file name, a path or any content, and exits with code 3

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

### Requirement: RF-23 NetFlow v5 sequence flows per file
The census SHALL group the well-formed NetFlow v5 datagrams of each file into sequence flows keyed by source address, destination port, `engine_type` and `engine_id`, numbered from 1 in order of their first datagram in that file, and SHALL process each flow's datagrams in capture order. Each file SHALL start with no flows and no expected sequence, so that nothing is carried from one file to the next. Per file, it SHALL print totals over all its flows, including the number of flows not detailed. At most 1024 flows per file SHALL be tracked: the datagrams and records of further flows SHALL be included in the file's totals, the output SHALL state that the limit was reached, and the conclusions of the analysed flows SHALL NOT be presented as conclusions about the whole capture. At most 32 flows per file SHALL be detailed, chosen deterministically with the flows that show anomalies first, and the flows not detailed SHALL NOT be identified in any way. Per detailed flow, it SHALL print the datagrams, the records and the records that appear lost by the receiver's current rule as separate counts.

#### Scenario: One sequence without losses
- **WHEN** a file holds 40 datagrams of one exporter whose sequences follow each other by their record counts
- **THEN** the file has 1 flow with 40 datagrams, their records, 0 apparently lost records by the current rule, every gap in range 0 except the first, the conclusion `single_sequence_per_record`, evidence `conclusive` and loss cause `none`

#### Scenario: One datagram withheld
- **WHEN** one datagram of 30 records is left out of such a file
- **THEN** the flow shows 30 apparently lost records by the current rule and one gap in range ahead 1 to 30, and the conclusion `single_sequence_per_record` with loss cause `real_or_capture`

#### Scenario: Variable records per datagram
- **WHEN** consecutive datagrams of one exporter hold between 2 and 30 records and each sequence follows the previous one by its count
- **THEN** no record appears lost under the per-record unit, the per-datagram unit does not fit, and the conclusion is `single_sequence_per_record`

#### Scenario: Two independent files
- **WHEN** two files are given, the second continuing the sequence of the first after a gap
- **THEN** each file reports its own flow numbered 1, the first datagram of the second file is counted as first and not as a gap, and no loss is counted across the files

#### Scenario: Several exporters and ports
- **WHEN** a file holds datagrams from two documentation source addresses to the same port, and from one of them to a second port, all with the same engine values
- **THEN** the file reports 3 flows, numbered by first appearance, and no address or port appears in the output

#### Scenario: More flows than are tracked
- **WHEN** a file holds 1026 flows
- **THEN** 1024 flows are analysed, the file totals include the datagrams and records of the other 2, and the output states that the flow limit was reached

#### Scenario: More flows than are detailed
- **WHEN** a file holds 40 flows, of which only the last to appear has a withheld datagram
- **THEN** 32 flows are detailed, the flow with the withheld datagram is one of them, the file totals count all 40 flows and their datagrams and losses, `flows_not_detailed` is 8, and two runs give identical output

### Requirement: RF-23 Sequence anomalies counted per flow
Per detailed flow, the census SHALL print the distribution of the difference between the received and the expected sequence, in these ranges: first datagram, zero, ahead 1 to 30, ahead 31 to 1000, ahead 1001 to 1000000, ahead over 1000000, behind 1 to 30, behind 31 to 10000 and behind over 10000. It SHALL also print the counts of:
- duplicates (same sequence, same content and same UDP source port), identical datagrams from another source port (same sequence and content), and reused sequences (same sequence, other content), detected within a window of the last 1024 datagrams of the flow;
- late datagrams (arriving after a datagram with a later sequence);
- `sys_uptime` decreases, and those over 60 seconds;
- `flow_sequence` wraps and `sys_uptime` wraps, each separately;
- restarts and ambiguous joint backward jumps.

A joint backward jump of `flow_sequence` and `sys_uptime` SHALL be counted as a restart only when the datagrams that follow it continue from it coherently in sequence and time. It SHALL be counted as a late datagram when they continue the earlier sequence, and as ambiguous when both hold, when neither holds or when nothing follows. A following datagram continues when d = its sequence − (previous sequence + previous record count), modulo 2³², is between 0 and 30 (between 0 and 1 for the per-datagram unit, with a step of 1) and `sys_uptime` does not go back.

Payload digests, and the digests of how each model partitions the datagrams, SHALL never be printed, also with `--detail`, and SHALL be discarded with the ordinals at the end of each file.

#### Scenario: Duplicated datagrams
- **WHEN** two datagrams of a lossless sequence are received twice with the same content
- **THEN** the flow counts 2 duplicates and 0 reused sequences, and the per-record model without separation counts no loss and full coverage

#### Scenario: Out-of-order datagrams
- **WHEN** a datagram arrives after the one that follows it in sequence
- **THEN** the flow counts 1 late datagram, one gap ahead and one gap behind in their ranges, 0 apparently lost records by the current rule, and full coverage in the per-record model without separation

#### Scenario: Exporter restart confirmed by the following datagrams
- **WHEN** after 25 datagrams both `flow_sequence` and `sys_uptime` go back to low values and the next datagrams continue from there in sequence and time
- **THEN** the flow counts 1 restart, 0 ambiguous jumps, 1 `sys_uptime` decrease over 60 seconds, 0 apparently lost records and no wrap

#### Scenario: Restart followed by a lost datagram
- **WHEN** a restart is followed by the loss of one datagram of 30 records and the sequence then continues
- **THEN** the restart is confirmed, because d = 30 is within the margin, and not counted as ambiguous

#### Scenario: Following datagrams compatible with both explanations
- **WHEN** the datagrams after a joint backward jump continue both from it and from the datagram before it
- **THEN** the jump is counted as ambiguous

#### Scenario: Very late datagram that looks like a restart
- **WHEN** a datagram with a sequence and a `sys_uptime` both far below the current ones arrives, and the next datagrams continue the current sequence and time
- **THEN** it is counted as a late datagram, not as a restart, and no restart is counted

#### Scenario: Joint backward jump that cannot be resolved
- **WHEN** the last datagram of a file goes back in both sequence and `sys_uptime`
- **THEN** it is counted as an ambiguous jump, neither as a restart nor as late

#### Scenario: flow_sequence wrap
- **WHEN** a lossless sequence passes from just below 2³² to just above 0
- **THEN** the flow counts 1 `flow_sequence` wrap, 0 `sys_uptime` wraps, 0 restarts and 0 apparently lost records

#### Scenario: sys_uptime wrap
- **WHEN** `sys_uptime` passes from just below 2³² milliseconds to just above 0 while the sequence continues
- **THEN** the flow counts 1 `sys_uptime` wrap, 0 `sys_uptime` decreases, 0 restarts and 0 apparently lost records

### Requirement: RF-23 Explanation models with defined coverage
For each detailed flow, the census SHALL print the losses under the receiver's current rule and one line for each of 10 models: advance per record and advance per datagram, each with no separation, separated by UDP source port, by sampling mode, by sampling interval, and into reconstructed chains.

Each line SHALL give:
- the subsequences;
- the losses in the model's own unit: apparently lost records for the per-record unit, apparently lost datagrams for the per-datagram unit, with no records estimated from lost datagrams;
- the coverage;
- the share of unexplained transitions (overlap, uncertain and ambiguous) per 10 000 moves;
- whether the model fits the experimental criteria.

**Coverage and transitions.**
- Exact duplicates SHALL be excluded from every model. An identical datagram from another source port SHALL reach every model, so that all models account for the same datagrams: a neutral duplicate where the source port does not separate, and classified without adding received units where it does.
- Every other datagram SHALL be classified once as first, in sequence, ahead, late, overlap, uncertain, uncertain before the start, restart, reset or ambiguous.
- A datagram behind the expected sequence SHALL be late only when its whole range lies inside gaps recorded earlier, which it then fills. A datagram behind the first sequence seen in its segment, with nothing to confirm an overlap, SHALL be uncertain before the start, counting neither for nor against the fit. Otherwise it SHALL be an overlap, which counts against the fit.
- At most 64 gap ranges SHALL be recorded per subsequence. Beyond that, the oldest ranges are forgotten (their units stay lost) and are covered by one forgotten span. A datagram behind that could have filled a forgotten range SHALL be counted apart as uncertain, never as a confirmed overlap.
- Coverage SHALL be the received units divided by the received units plus the units still lost, with overlap, uncertain and ambiguous datagrams adding nothing to either.

**Chains.** The reconstructed-chains lines SHALL be labelled as heuristic.

**Interleaving.** A separated model SHALL be counted as interleaved only when two of its subsequences, taking only their datagrams in capture order, switch from one to the other a minimum number of times in each direction, an experimental criterion printed with the others. One late datagram inside another subsequence SHALL NOT make them interleaved.

**Never printed.** The census SHALL NOT print the values that separate the subsequences, and SHALL NOT choose or rank a model by its number of losses.

**With `--detail`**, it SHALL also print, per model, the reasons why it does not fit, or why a fitting model is not counted or not conclusive, as codes from a closed vocabulary that read the fit's conditions without changing them, the resets, overlaps, uncertain and ambiguous transitions and the forgotten gaps, and per subsequence, up to 8, the datagrams, records, losses and loss rate.

#### Scenario: Two interleaved sequences with the same key
- **WHEN** two lossless sequences with the same exporter, port and engine values, sent from two UDP source ports, alternate in one file, with at least 20 datagrams each
- **THEN** the current rule and the unseparated models show losses, resets or low coverage, the per-record model separated by source port shows 2 subsequences, 0 apparently lost records and full coverage, the conclusion is `interleaved_by_source_port` with unit `per_record`, and neither port appears in the output

#### Scenario: Interleaving that only the chains explain
- **WHEN** two lossless sequences with the same key and the same source port alternate, with at least 20 datagrams each
- **THEN** no attribute separation fits, the per-record chains line is labelled heuristic and shows 2 subsequences without losses, the conclusion is `compatible_with_interleaving`, evidence `insufficient` and loss cause `undetermined`

#### Scenario: Exporter that advances per datagram
- **WHEN** an exporter sends 30 datagrams of varying numbers of records whose sequence grows by 1 per datagram
- **THEN** the current rule counts the datagrams behind its expected sequence as out of order with a gap behind (with a constant record count it catches up every count datagrams; with varying counts the pattern varies), the per-record model without separation counts them as overlaps and does not fit, the per-datagram model without separation shows 0 apparently lost datagrams and no apparently lost records at all, and the conclusion is `single_sequence_per_datagram`

#### Scenario: Lost datagram counted in datagrams
- **WHEN** one datagram is withheld from an exporter that advances per datagram
- **THEN** the per-datagram model shows 1 apparently lost datagram and no line estimates its records

#### Scenario: More than 64 gaps
- **WHEN** a subsequence records 70 gaps, and later a datagram arrives behind the expected sequence inside the range of one of the 6 forgotten gaps
- **THEN** the datagram is counted as uncertain, not as late or as an overlap, the forgotten gaps are counted, and the flow's conclusion is `gap_limit_reached` with evidence `insufficient`

#### Scenario: Compact and detailed output
- **WHEN** the same capture is read without and with `--detail`
- **THEN** without it each detailed flow has one counts line, one gaps line, one anomalies line, 10 model lines and its conclusion lines; with it, the same lines are followed by the resets, ambiguous transitions and per-subsequence rates; and the lines before the sequence section are identical in both runs

### Requirement: RF-23 Conclusion and evidence per flow
For each detailed flow, the census SHALL print one conclusion from a closed vocabulary, an evidence level (`conclusive` or `insufficient`) and a loss cause (`none`, `real_or_capture` or `undetermined`). They SHALL follow from experimental fit criteria, which SHALL be printed at the start of the sequence section, marked as experimental, together with the cap of detailed flows.

**Insufficient evidence.** Evidence SHALL be `insufficient` in each of these cases, and then no explanation is given as the confirmed cause:
- the flow has fewer than 20 datagrams;
- no model fits;
- more than one distinct explanation fits equally;
- only the reconstructed chains fit;
- the only fitting explanation has uncertain transitions or forgotten gaps.

**Capture loss.** Loss in the capture itself SHALL be given only as part of `real_or_capture`, and only when a single conclusive explanation still has losses.

#### Scenario: Criteria printed as experimental
- **WHEN** the census reads any capture
- **THEN** the sequence section starts with a line marking the criteria as experimental and one line per criterion, including the cap of detailed flows

#### Scenario: Too few datagrams
- **WHEN** a flow has 5 datagrams
- **THEN** its conclusion is `too_few_datagrams`, evidence `insufficient` and loss cause `undetermined`

#### Scenario: Single-record datagrams cannot tell the advance unit
- **WHEN** every datagram of a lossless flow of 30 datagrams holds one record
- **THEN** the per-record and per-datagram models without separation both fit, the conclusion is `several_explanations_fit`, evidence `insufficient` and loss cause `undetermined`

#### Scenario: Gaps with no explanation
- **WHEN** a flow's sequence jumps irregularly so that no model fits
- **THEN** the conclusion is `no_explanation_fits`, evidence `insufficient` and loss cause `undetermined`

#### Scenario: Not the model with the fewest losses
- **WHEN** a model that does not fit shows fewer losses than the one that fits
- **THEN** the conclusion follows the fitting model

### Requirement: RNF-04 Nothing identifying in the sequence diagnostic
Every line of the census SHALL have the form `label: value`. The label SHALL contain only lowercase letters, digits, spaces, `_` and `/`. The value SHALL be a number, a code from the closed vocabulary, or named numeric fields `name=number`.

None of these SHALL appear in the output or in any error message, including usage errors, missing paths, unreadable files, unsupported files, truncated captures and internal errors:
- addresses, source or destination ports;
- engine types or ids;
- sampling modes or intervals in the `netflow/5 sequence` section (the census lines before it keep their datagram counts per sampling mode and interval, unchanged);
- file names or paths;
- absolute timestamps;
- payload bytes or payload digests.

#### Scenario: Synthetic capture with identifying values
- **WHEN** the census reads, with and without `--detail`, from a directory and file whose names contain a distinctive token, synthetic captures with documentation IPv4 and IPv6 source addresses, distinctive source and destination ports, engine ids and sampling intervals
- **THEN** every line matches the grammar, every non-numeric value belongs to the vocabulary, and none of those addresses, ports, engine ids, the token, the capture timestamps, the payload bytes or any payload digest appears in stdout or stderr, nor any of those sampling values in the `netflow/5 sequence` section

#### Scenario: Errors carry no names
- **WHEN** the census is run with an unknown option followed by an argument holding a distinctive token, with a missing path, with a directory instead of a file, with a pcapng file, with a truncated capture and with a file that makes it fail internally, each named with a distinctive token
- **THEN** it exits with codes 2, 2, 2, 2, 0 and 3 respectively, error messages name files only by position, and the token appears neither in stdout nor in stderr

#### Scenario: The replay reads no endpoints
- **WHEN** `flow_replay.py` reads a capture
- **THEN** the pcap reader returns no address or port to it, and its output is unchanged


## Why

On the evaluation network, the NetFlow v5 lost-flow counts look anomalous (hypothesis NF3 in `docs/vendors/README.md`). The receiver follows `flow_sequence` per exporter, listen port, `engine_type` and `engine_id` (`netscanner/netflow/sequence.py`), but nothing tells whether the numbers come from real losses or from how the exporter numbers its datagrams. Possible causes include interleaved sequences, reordering, duplicates, restarts, counter wraps, or a sequence that advances per datagram.

The census only prints totals for the whole capture, keyed by engine. The real captures can only be read by the author, locally, and never by any AI tool. Before anything in the receiver is corrected, the author therefore needs a local diagnostic that separates those explanations using aggregate numbers only.

## What Changes

- **NetFlow v5 sequence diagnostic in `scripts/flow_census.py`.**
  - Per file, the datagrams are grouped into *sequence flows* (exporter source address, destination port, `engine_type`, `engine_id`), numbered #1, #2… in order of first appearance.
  - The key values stay in memory only.
  - Each file starts its flows from zero; nothing is carried from one file to the next.
  - Capture order is preserved, so reordering can be seen.
- **Per flow, aggregate counts only:**
  - datagrams, records and records that appear lost, each counted separately;
  - the distribution of the difference between the received and the expected sequence, in fixed ranges;
  - duplicates (same sequence and same content), reused sequences (same sequence, other content), late datagrams;
  - `sys_uptime` decreases;
  - wraps of `flow_sequence` and of `sys_uptime`, each counted separately.
- **Restarts.** A joint backward jump of `flow_sequence` and `sys_uptime` is resolved with the datagrams that follow it, by temporal coherence: a restart, a late datagram, or ambiguous when they cannot tell.
- **Explanations side by side, never picked by fewest losses.**
  - Lost records with the receiver's current rule.
  - Ten explicit models: advance per record and advance per datagram, each with no separation, separated by UDP source port, by sampling mode, by sampling interval, or into reconstructed chains.
  - Each model gives its subsequences, its losses in its own unit (apparently lost records or apparently lost datagrams, never records estimated from datagrams) and its coverage, which is defined exactly, with one class per transition.
  - Reconstructed chains are labelled as a heuristic and never give a conclusive result.
- **A conclusion per flow from a closed vocabulary.**
  - The evidence level tells conclusive results apart from those where the evidence is insufficient. It is insufficient whenever several explanations fit equally.
  - Losses in the capture itself cannot be observed in a pcap. They are named only as a possible cause when nothing else explains the gaps.
- **Compact output by default.**
  - The section starts with the experimental criteria and the cap of detailed flows.
  - Each detailed flow gets a short block: counts, gap distribution, anomalies, one line per model, and the conclusion.
  - `--detail` adds the per-subsequence rates and the remaining counts.
- **At most 32 detailed flows per file.** The choice is deterministic and puts flows with anomalies first. The file totals include every flow and count the flows not detailed, without identifying them.
- **Confidentiality of the output and of every error.**
  - Nothing printed holds an address, port, engine id, sampling value, file name or path, absolute timestamp, payload byte or digest. That covers the normal output and every error: usage, missing or unreadable files, unsupported files, truncated captures and internal errors.
  - Errors name a file only by its position on the command line.
  - An unexpected failure prints a fixed message and exits with code 3.
- **pcap reader.** `scripts/flow_pcap.py` can also return the source address, source port and destination port of a datagram, as opaque in-memory values, only when the caller asks. `flow_replay.py` does not ask and is unchanged.
- **Unchanged.**
  - The census's existing lines keep their labels, values and behaviour. They model what the receiver counts after a replay.
  - The receiver, the production sequence algorithm (`netflow/sequence.py`), the database schema and the lab.
  - The discrepancy between the archived `add-netflow-v5-input` D14 text and the census code is documented, not corrected.

## Requirement IDs

- **OE5, RF-23 [E]:** the NetFlow v5 receiver's lost-flow count is diagnosed, not changed.
- **OE6:** the evaluation needs to know whether the traffic losses reported on real devices are real.
- **RNF-04 [E]:** malformed or unexpected capture data never crashes the tool and never shows content.
- **RNF-10 [E]:** every explanation is tested with synthetic captures.
- **Hypotheses:** NF3 is restated with its alternatives, and a new hypothesis NF6 (several export processes share one sequence key) is added. Both stay Pending. NF6 is never confirmed by the reconstructed chains alone.

## Out of scope

- Any change to the receiver, to the production sequence rule, to stored data or to the database schema. A correction, if one is needed, is a later change, decided after the author runs the diagnostic on real captures.
- Changes to the lab or to its generators. The tests build their captures with the existing generator functions.
- Reading pcapng, NetFlow v9 or IPFIX sequences.
- Estimating the size of lost flows, or the records of lost datagrams.
- Showing any per-datagram detail, any key value, or any time series.
- Reading the kernel drop counters of the capture tool. The procedure asks the author to note them by hand.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `flow-capture-tools`:
  - the census adds the NetFlow v5 sequence diagnostic per file and per sequence flow, with its models, conclusions, evidence level and a `--detail` option;
  - its output may contain closed codes and named numeric fields besides numbers;
  - error messages never show file names, paths or content;
  - a new exit code, 3, for an internal error.

## Impact

- **Scripts.** `scripts/flow_census.py` (diagnostic), `scripts/flow_pcap.py` (optional endpoint values), `scripts/tests/test_flow_census_sequence.py` (new), `scripts/tests/flow_helpers.py` (NetFlow captures with chosen documentation addresses and ports).
- **Docs.**
  - README: the census section, with the experimental criteria.
  - `docs/architecture.md`: the procedure with a real capture, and the D14 discrepancy.
  - `docs/vendors/README.md`: NF3 with its alternatives, and NF6.
  - CHANGELOG.
- **Unchanged.** Backend, frontend, database, Compose, lab. No new dependency.

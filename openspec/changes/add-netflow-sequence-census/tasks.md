## 1. Test captures and pcap endpoints

- [x] 1.1 Add to `scripts/tests/flow_helpers.py` a builder of NetFlow v5 captures from (payload, source address, source port, destination port) tuples, IPv4 or IPv6, using the existing generator functions (`gen.ipv4`, `gen.ipv6`, `gen.udp`, `gen.link_frame`, `nfgen.datagram`). It uses documentation addresses only and changes nothing in `lab/`. Add a helper that builds lossless sequences with a given start, record counts, advance unit (per record or per datagram), `sys_uptime` start and step, engine values and sampling field. Test the helpers with the census's existing lines
- [x] 1.2 Add `endpoints: bool = False` to `flow_pcap.read_records` and `iterate` (design D2). With it, a UDP record also carries the packed source address and the source and destination ports, for IPv4 and IPv6 and every supported link type. Update the module docstrings. Tests:
  - endpoint values for each link type and both IP versions;
  - with the default, no endpoint is returned;
  - `flow_replay.py` output and behaviour unchanged (its tests pass unmodified)

## 2. Sequence flows, counts and joint backward jumps

- [x] 2.1 In `flow_census.py`, add the per-file sequence diagnostic (design D3):
  - well-formed NetFlow v5 datagrams grouped by (source, destination port, engine type, engine id);
  - raw values replaced by per-file ordinals at once;
  - flows numbered by first appearance, capture order kept;
  - a fresh state per file;
  - at most 1024 tracked flows, the rest counted as untracked datagrams.

  Tests: one sequence without losses, several exporters and ports, two independent files, malformed datagrams excluded
- [x] 2.2 Add the per-flow counts of design D4:
  - datagrams, records;
  - the current rule as a copy of the receiver's, run per flow;
  - the gap ranges;
  - duplicates and reused sequences by 8-byte digest within a 1024-digest window;
  - late datagrams;
  - `sys_uptime` decreases, those over 60 s and `sys_uptime` wraps;
  - `flow_sequence` wraps.

  Tests: a datagram withheld, duplicates, out-of-order datagrams, variable records per datagram, `flow_sequence` wrap, `sys_uptime` wrap. Also a test that the per-flow current rule agrees with `netscanner.netflow.sequence.SequenceTracker` on the same datagrams (imported only in the test, as today)
- [x] 2.3 Add the resolution of joint backward jumps of design D7, with a lookahead of up to 3 datagrams: restart, late or ambiguous. Tests: a restart confirmed by the following datagrams, a very late datagram that looks like a restart, an unresolved jump at the end of a file

## 3. Explanation models

- [x] 3.1 Add the models of design D5:
  - per-record and per-datagram units, each with the separations none, source port, sampling mode and sampling interval;
  - duplicates excluded;
  - each datagram classified as one transition, with outstanding loss, received units and `coverage_bp` as defined;
  - losses in the model's own unit only, never records estimated from datagrams;
  - resets, ambiguous transitions, the fit criteria;
  - per subsequence: datagrams, records and losses kept for every subsequence; the grouping into up to 8 plus `other` and `loss_bp` are computed in group 5, when the output is rendered.

  Tests:
  - the coverage of each transition class (late fills recorded gaps; a datagram behind that is not inside a gap is an overlap; duplicates, overlaps, uncertain and ambiguous datagrams add nothing);
  - more than 64 gaps: the oldest are forgotten and counted, a datagram behind inside a forgotten range is `uncertain` (not late, not overlap), and one outside every gap and the forgotten span is still an overlap;
  - two interleaved sequences by source port;
  - an exporter advancing per datagram, with and without a withheld datagram;
  - separation by sampling mode and by sampling interval;
  - more than 8 subsequences
- [x] 3.2 Add the reconstructed chains of design D6: greedy assignment in capture order, at most 8 chains, chains under 3 datagrams counted as `fragments`. Tests: two interleaved sequences with the same key and source port; a lossy single sequence

## 4. Conclusions and flow selection

- [x] 4.1 Add the conclusion rules of design D8, with the thresholds as module constants:
  - distinct explanations grouped by unit and partition;
  - one `conclusion`, `conclusion unit` when it applies, `evidence` and `loss_cause` per flow.

  Tests, one per row of the D8 table:
  - too few datagrams;
  - no explanation fits;
  - several explanations fit (single-record datagrams);
  - only the chains fit;
  - a single sequence per record, with and without loss;
  - a single sequence per datagram;
  - interleaved by source port, by sampling mode and by sampling interval;
  - gap limit reached (uncertain transitions make the evidence insufficient).

  Also a test that the conclusion follows the fitting model when a model that does not fit has fewer losses
- [x] 4.2 Add the selection of detailed flows of design D10 and the file totals over all flows. Tests: 40 flows with the anomaly in the last one, totals over all 40, `flows_not_detailed`, identical output over two runs

## 5. Output and errors

- [x] 5.1 Render the diagnostic as in design D9:
  - the experimental criteria first;
  - per file totals, with `flow_limit_reached` and the untracked datagrams and records;
  - the compact block per detailed flow, with the chains lines labelled `heuristic`;
  - with `--detail`, the extra lines;
  - after the existing lines, which stay unchanged.

  Tests:
  - every line matches the grammar, and every non-numeric value is in the vocabulary;
  - the existing NetFlow tests pass with their assertions unmodified; only their output reader stops at the first `netflow/5 sequence` line (decided at the group 5 review: the section is always printed and its values are not all numbers), and a test checks that the lines before the section are identical to the existing render;
  - compact and `--detail` output of the same capture;
  - a capture with no NetFlow prints the criteria and the file totals with 0 flows
- [x] 5.2 Add the error handling of design D11. Every error message names files by position only; an internal error prints a fixed message with no traceback and exits with 3. Tests, each with a distinctive token in the names and paths:
  - an unknown option followed by an argument holding the token;
  - a missing path;
  - a directory instead of a file;
  - a pcapng file;
  - a truncated capture;
  - a forced internal error.

  Check the exit codes 2, 2, 2, 2, 0 and 3, and that the token is absent from stdout and stderr
- [x] 5.3 Add the confidentiality test of the diagnostic, run with and without `--detail`. It uses synthetic captures with IPv4 and IPv6 documentation source addresses, distinctive source and destination ports, engine ids and sampling intervals, in a directory and file named with a distinctive token. None of those values, the token, the capture timestamps, the payload bytes, any payload digest or any model partition digest appears in stdout or stderr

## 6. Documentation and full checks

- [x] 6.1 Update the documentation:
  - README census section: the diagnostic, `--detail`, the models and the coverage, the experimental criteria, the conclusion vocabulary, that chains are heuristic, that conclusions are about the capture and, when the flow limit is reached, only about the analysed flows, and that duplicates are detected within a 1024-datagram window per flow;
  - `docs/architecture.md`: the procedure with a real capture, including noting tcpdump's kernel drops by hand, and the discrepancy between the archived `add-netflow-v5-input` D14 text and the census code (documented, not corrected);
  - `docs/vendors/README.md`: NF3 restated with how the diagnostic verifies it, with the corrected sign of the per-datagram case (gaps behind, not count − 1 lost), and NF6 added, both Pending, with NF6 never confirmed by chains alone;
  - CHANGELOG
- [x] 6.2 Run `scripts/tests` as in CI (Linux container, uid 1001, with git; it includes the agreement test with the receiver's `SequenceTracker`), the pre-commit hooks on every changed file and `openspec validate --all --strict`. Record the results

  Results (group 6): `scripts/tests` in a Linux container as uid 1001 with git, no `GIT_*` variables and the shared `.git` read-only: 315 passed, including the agreement test with the receiver's `SequenceTracker`. Pre-commit hooks on the 15 files changed by the branch: confidentiality, licence headers, secrets, ruff check and ruff format passed. `openspec validate --all --strict`: 23 passed, 0 failed.

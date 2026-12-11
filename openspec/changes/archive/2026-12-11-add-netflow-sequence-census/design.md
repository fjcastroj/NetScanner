## Context

NetFlow v5 carries `flow_sequence`, the sequence number of the first flow of a datagram, which counts flows modulo 2³². The receiver (`add-netflow-v5-input` D10, `netscanner/netflow/sequence.py`) keys sequences by (device, listen port, `engine_type`, `engine_id`). It expects the next datagram at `flow_sequence + count`. With d the difference between the arrived and the expected sequence:

| d | Receiver's effect |
|---|---|
| 0 < d ≤ 1 000 000 | counts d lost flows |
| −10 000 ≤ d < 0 | counts the datagram as out of order and takes its flows back from the losses |
| anything else, or `sys_uptime` more than 60 s lower than before | counts an exporter restart, with no loss |

On the evaluation network the lost-flow counts are anomalous. NF3 says that the Juniper firewall counts exported flows per engine and restarts only with the export process. It is Pending, and several other explanations are possible.

Facts that shape this design:

| Fact | Consequence |
|---|---|
| The real captures can only be read by the author, locally. No AI tool may read them or their content | The diagnostic is a local, standard-library tool with aggregate output. Its conclusions must be readable without the capture |
| `flow_census.py` keys NetFlow sequences by (`engine_type`, `engine_id`) only, across all files. `add-netflow-v5-input` D14 says "per source address and engine" | The existing lines model what the receiver counts after the capture is replayed to one port. They stay as they are; the discrepancy is documented, not corrected (D1) |
| `flow_pcap.py` never extracts addresses or ports | Separating exporters, destination ports and source ports needs them. They are added as opaque in-memory values, on request only (D2) |
| The census accepts several files and processes them in command-line order | Each file is analysed on its own, identified by its position (D3) |
| A pcap cannot show what the capturing host dropped. tcpdump reports kernel drops only on its terminal | Capture loss is never concluded, only named as a possible cause. The procedure asks the author to note tcpdump's drop line by hand (D11) |
| The existing tests check that every output line matches `label: number` and that no identifying token appears | The format grows only by closed codes and `name=number` fields, checked the same way (D9) |

## Goals / Non-Goals

**Goals:**
- separate, with aggregate numbers only, these explanations of the receiver's lost flows:
  - interleaved sequences;
  - reordering;
  - duplicates;
  - exporter restarts;
  - wraps of `flow_sequence` and of `sys_uptime`;
  - advance per datagram;
  - real losses or capture losses;
- show the receiver's current count next to each alternative, never pick one by its result;
- say when the evidence is insufficient, including when several explanations fit equally;
- keep the census's existing output, rules and confidentiality.

**Non-Goals:**
- changing the receiver, its rule, stored data or the schema;
- estimating the size of lost flows, or the records of lost datagrams;
- per-datagram output, time series or any key value;
- NetFlow v9 or IPFIX sequences;
- changing the lab.

## Decisions

### D1. The existing lines stay; the diagnostic is a new section — Decision

The census's NetFlow lines (`netflow/5 lost_flows` and the rest) keep their labels, values and rules. After the replay of `add-netflow-v5-input` D14, every datagram reaches one port of one device. Their engine-only key across all files is therefore what the receiver counts, and NF3's first check compares the two.

**The D14 discrepancy.** D14's text says that sequences are "tracked per source address and engine", while the code keys by engine only.
- The discrepancy is documented in `docs/architecture.md` and in this design.
- The existing lines are described as "as the receiver counts after a replay".
- Neither the census's existing lines, the receiver nor the production logic is corrected, and the archived D14 is left as it is.

The diagnostic adds lines prefixed `netflow/5 sequence`, after the existing ones.

- *Alternative: rekey the existing lines by source address and port.* Discarded: they would stop matching the receiver after a replay.
- *Alternative: a separate script.* Discarded: the census is the tool to extend, and both share the pcap reading, the classification and the malformed-datagram checks.

### D2. Endpoint values from the pcap reader, opaque and on request — Decision

`flow_pcap.read_records` and `iterate` gain a keyword `endpoints: bool = False`. With it, a UDP record also carries:
- `source`: the packed source address bytes, 4 or 16;
- `source_port` and `destination_port`: integers.

Without it, the record is the same as today, so `flow_replay.py` is unchanged.

The census replaces each value with an ordinal as soon as it reads it, in per-file dictionaries discarded at the end of the file. No raw value is formatted, logged or kept after the file. The module docstrings change from "never extracted" to "extracted only on request, never printed or stored".

- *Alternative: a keyed hash with a per-run random key.* Discarded. The key lives in the same memory as the values, so it adds nothing over discarding them.
- *Alternative: key only by engine, as today.* Discarded. Several exporters, or two collectors on different ports, would mix, which is one of the explanations to be separated.
- The destination address is not part of the key: the receiver keys by listen port.

### D3. Sequence flows, per file, in capture order — Decision

- **The key.** A sequence flow is (source address, destination port, `engine_type`, `engine_id`), the census's counterpart of the receiver's key.
  - The source address stands for the exporter. The receiver uses the attributed device; in a capture taken before Docker, the source is the exporter's own address.
  - Flows are numbered #1, #2… by their first datagram in the file.
- **One file at a time.** Each file starts with no flows and no expected sequences. Files are identified by their position on the command line, never by name.
- **Capture order.** Datagrams are processed in the order of the file's records, never sorted.
- **Bounds.**
  - The state per flow is bounded: counters, the models' expected values, a lookahead of 3 datagrams (D7) and a window of 1024 digests (D4).
  - At most 1024 flows per file are tracked. Datagrams of further flows are not analysed. Their datagrams and records are counted (`untracked_datagrams`, `untracked_records`) and included in the file's general totals.
  - When that happens, the output says so explicitly (`flow_limit_reached: 1` in the file totals; D9). The conclusions of the analysed flows are about those flows only. They are not extrapolated to the whole capture, and the README says so.
- Only well-formed datagrams take part, by the census's existing checks (count 1 to 30 and length `24 + 48 × count`). Malformed ones are already counted by the existing lines.

### D4. Counts per flow — Decision

| Count | Meaning |
|---|---|
| `datagrams`, `records` | well-formed datagrams and the sum of their `count` |
| `apparently_lost_records current_rule` (with `out_of_order` and `restarts` of that rule) | a copy of the receiver's rule, run on this flow only |
| gap distribution | d against the current rule's expected sequence, before its restart decision, in the ranges: first datagram, zero, ahead 1–30, 31–1000, 1001–1000000, over 1000000, behind 1–30, 31–10000, over 10000 |
| `duplicates` | same sequence, same payload digest and same UDP source port as a datagram within the last 1024 of the flow |
| `cross_port_identical` | same sequence and same payload digest as a datagram in that window, from another UDP source port. It is not removed before the models: it reaches every model (D5), and takes no part in the steps, `late` or D7 |
| `sequence_reused` | same sequence as a datagram in that window, with another digest |
| `late` | not a duplicate, and its sequence is lower than the highest sequence already seen in the flow (modulo 2³², within half the space) |
| `uptime_back` | `sys_uptime` lower than the previous datagram's, wraps excluded |
| `uptime_back_over_60s` | the same, by more than the receiver's 60 s |
| `uptime_wrap` | the raw value decreased, but the modular step forward is at most 1 hour |
| `sequence_wrap` | the raw sequence decreased, but the modular d is in (0, 1 000 000] |
| `restarts`, `restarts_ambiguous` | joint backward jumps resolved by D7 |

- 30 is the most records one datagram holds. The other ranges reuse the receiver's thresholds, so each range tells which branch of its rule a gap took.
- **Window.** Duplicates and reused sequences are detected only within a window of the last 1024 datagrams of each flow, by sequence and digest. A repeat of a datagram older than that is not recognised: it is processed as a datagram behind the expected sequence. The README states the limit.
- **Digests.** Digests are 8-byte BLAKE2b values. They are kept in memory only and are never printed, with or without `--detail`. Like the ordinals of D2, they are discarded when each file ends, together with every datagram kept for the resolution and the models. Only counts remain. A test checks it.
- Duplicates and reused sequences are counted as such and take no further part: no `sys_uptime` or sequence step, no `late`, no D7 resolution. The current rule still sees them, as the receiver does.
- The gap distribution and the current rule are computed on arrival. `late`, `restarts` and `restarts_ambiguous` are counted after D7 has resolved any pending joint backward jump.

### D5. Models, transitions and coverage — Decision

**A model** is one advance unit with one separation.

| Unit | Step per datagram | Losses counted in |
|---|---|---|
| `per_record` | `count` | apparently lost records |
| `per_datagram` | 1 | apparently lost datagrams. The records of a lost datagram are unknown and are not estimated |

| Separation | Subsequences |
|---|---|
| `none` | the whole flow |
| `by_source_port` | one per UDP source port |
| `by_sampling_mode` | one per sampling mode (2 bits) |
| `by_sampling_interval` | one per sampling interval (14 bits) |
| `chains` | reconstructed, heuristic (D6) |

That makes 10 models per flow.

**Transitions.** Every datagram of a subsequence, in capture order, is classified exactly once. Exact duplicates (D4) are removed first, from every model.

**Identical datagrams from another source port.** A `cross_port_identical` datagram reaches every model, so that all models account for the same set of datagrams and their coverages are comparable; each model counts them (`cross_port_identical`, with `--detail`).
- In the models that do not separate by source port it is a neutral duplicate: its original was already modelled, so it is not classified, adds nothing and does not move the expected sequence.
- In the `by_source_port` models it is classified in its port's subsequence, so that subsequence keeps its own expected sequence, but it adds no received units, and its transitions do not count among the moves of the 1 % criterion. An `overlap` or `uncertain` it causes still counts against the fit, so it never favours the separation.
- Then every model of one unit has the same received units; received plus lost units differ only by the losses each model finds, which is what coverage compares. A test checks it. They are neither received nor lost and are reported only by `duplicates`. For the others, with d the difference from the subsequence's expected sequence, in the model's unit:

| Class | Condition | Effect |
|---|---|---|
| `first` | first datagram of the subsequence | expected := its sequence + step |
| `in_sequence` | d = 0 | expected advances |
| `ahead` | 0 < d ≤ 1 000 000 | the gap [expected, sequence) is recorded as outstanding loss; expected advances |
| `late` | −10 000 ≤ d < 0, or a joint backward jump resolved as late by D7, and in both cases its whole range [sequence, sequence + step) lies inside recorded gaps | that range is removed from the outstanding gaps; expected unchanged |
| `overlap` | the same, but its range is not wholly inside recorded gaps: it repeats units already received, for example a sequence reused with other content, or the next datagram of an exporter that advances by less than its count | expected unchanged; no loss; counts as unexplained |
| `restart` | a joint backward jump resolved as a restart by D7 | expected restarts from it; no loss |
| `reset` | any other jump outside the ranges above | expected restarts from it; no loss; counts as unexplained |
| `uncertain` | a datagram behind the expected sequence whose range is not wholly inside recorded gaps but touches the forgotten span (below): it may fill a gap that was forgotten, or repeat received units | expected unchanged; no loss and nothing received; counted apart |
| `uncertain_start` | a datagram behind the expected sequence, not wholly inside recorded gaps nor touching the forgotten span, whose range starts before the first datagram of the current segment (the start of the capture, or of the last restart or reset): nothing seen can confirm an overlap | expected unchanged; no loss and nothing received; neutral: it counts neither for nor against the fit |
| `ambiguous` | a joint backward jump that D7 cannot resolve | expected unchanged; no loss |

- **Gaps and their limit.** The recorded gaps of a subsequence are kept as at most 64 ranges, so that the state per subsequence stays bounded.
  - When a 65th gap is recorded, the oldest range is *forgotten*. Its units stay in the outstanding loss, because they were never received, but the range itself is no longer known.
  - The subsequence keeps one *forgotten span*: from the start of the oldest forgotten range to the end of the newest one. It may also cover units that were received.
  - A datagram behind the expected sequence whose range is inside recorded gaps is `late`, as before.
  - If its range is not wholly inside recorded gaps but intersects the forgotten span, the census cannot tell a late fill from a repeat. It is `uncertain`, never a confirmed `overlap`, and it is counted apart (`uncertain`).
  - A range that intersects neither and starts before the segment's first datagram is `uncertain_start`.
- Only a range that intersects neither recorded gaps wholly nor the forgotten span, inside the segment, is an `overlap`.
  - `gaps_forgotten` counts the forgotten ranges of each model (shown with `--detail`).
- **Received units.** Each datagram adds its step to `received`, except duplicates, `overlap`, `uncertain`, `uncertain_start` and `ambiguous` datagrams, which add nothing.
- *Why gaps, not a counter.* With a plain counter, an exporter that advances per datagram (d = 1 − count < 0 at every datagram) would look like a run of late datagrams that give back nothing, and the per-record model would fit it with full coverage.

**Coverage.** `coverage_bp = ⌊10 000 × received ÷ (received + outstanding loss)⌋`, summed over the model's subsequences, with outstanding loss as it stands at the end of the file. It is 10 000 when nothing is lost.

**Fit.** A model *fits* when all of these hold:
- `coverage_bp` ≥ 9500;
- `reset` = 0;
- `overlap` + `uncertain` + `ambiguous` ≤ 1 % of the model's moves: transitions that are neither `first` nor `uncertain_start`, nor of a `cross_port_identical` datagram;
- every subsequence has at least 3 datagrams.

The thresholds (9500 bp, 1 %, 3 datagrams, and the 2 alternations below) are experimental criteria (D8). They are printed as such and stay experimental until real results exist; they are not tuned on synthetic captures alone.

**Interleaved subsequences.** A model with a separation (attribute or chains) is *interleaved* when two of its subsequences show a minimum of alternation: taking only the datagrams of those two, in capture order, the arrivals switch from the first to the second at least 2 times **and** from the second to the first at least 2 times (`MIN_ALTERNATIONS`, experimental, printed with the other criteria).
- One late datagram of one subsequence inside another is one switch each way: not interleaved. `A B A B A` is interleaved; `A A B A B B` is not.
- The switches are counted on arrival, per pair of subsequences, with at most 64 × 63 counters; they are discarded when the file ends.
- *Alternative: at least 3 datagrams of each within the span where both exist.* Discarded: it needs the arrival positions of every datagram, unbounded state.
- Subsequences that only follow one another explain nothing that the unseparated model does not. Examples: a single sequence split into two chains by two consecutive lost datagrams (60 records, beyond the margin of 30), or by one change of source port after a restart.
- Such a model may still fit, and its line says so. In D8 it counts as a distinct explanation only when it is interleaved.
- *Found in implementation (group 3):* without this rule, one double loss in a clean sequence made the chains model fit with no loss, and the flow fell to `several_explanations_fit`.

**Partition digest.** Each model keeps a digest of which subsequence each datagram went to, only to find models with the same partition (D8). It is internal: never printed, also with `--detail`; at the end of each file the models are grouped by unit and digest, and the digests are discarded. Only the index of the group's first model remains.

**Subsequences per model.** At most 64 subsequences per model are tracked. Datagrams of further ones are not modelled (`unmodelled`), and the model does not fit.

**Uncertain transitions in the conclusion.** An explanation whose model has any `uncertain` transition, or any forgotten gap, is never conclusive. D8 gives it evidence `insufficient` with the conclusion `gap_limit_reached`, because the uncertain datagrams could change its losses and its coverage.

- The current rule is not a model: it keeps duplicates and the receiver's exact behaviour, so that the difference shows their effect.
- *Alternative: coverage counted per transition (the share of `in_sequence`).* Discarded: one late datagram would count twice (a gap ahead, then behind) and reordering would look like loss.

### D6. Reconstructed chains — Decision (heuristic)

For interleaving that no field explains, the non-duplicate datagrams are assigned greedily, in capture order, to chains:
1. the chain whose expected sequence equals the datagram's;
2. otherwise the chain with the smallest gap ahead, of at most 30 records or 1 datagram;
3. otherwise a new chain, up to 8. Past 8, the datagram goes to the chain with the nearest expected sequence.

Chains with fewer than 3 datagrams are counted as `fragments` and make the model unfit.

**What the chains mean.** The chains model's output line is labelled `heuristic`. A fit of this model only says that the data are compatible with several interleaved sequences.
- It is never a demonstration of several export processes.
- Its conclusion always has evidence `insufficient` (D8).
- It never confirms NF6 by itself (D11).

- *Found in implementation (group 4):* an exporter that advances by 1 per datagram with a **constant** count n gives exactly the datagrams of n interleaved per-record sequences of step n. The per-record chains model then fits with n chains, and the flow is `several_explanations_fit`: the data cannot tell them apart. With varying counts, as real exporters send, the chains do not fit. The tests use varying counts for the per-datagram conclusion and keep one test of the constant case.
- *Alternative: sort by sequence and cluster.* Discarded: it loses capture order, which is needed to see reordering.

### D7. Joint backward jumps: restart, late or ambiguous — Decision

A datagram whose sequence goes back by more than 10 000 units **and** whose `sys_uptime` goes back by more than 60 s, wraps excluded, is only a candidate. A very late datagram looks the same.

The census resolves it with the datagrams that follow it in the same subsequence, up to 3, by temporal coherence:
**Continue.** For each following datagram, in turn from an origin, d = received sequence − (previous sequence + previous step), modulo 2³². It is measured against the expected value, never on the raw advance between sequences.
- The step is the previous datagram's record count for the per-record unit, and 1 for the per-datagram unit.
- It must hold that 0 ≤ d ≤ 30 for the per-record unit: at most one lost datagram of the NetFlow v5 maximum of 30 records. For the per-datagram unit it must hold that 0 ≤ d ≤ 1.
- `sys_uptime` must not go back; a wrap is not going back.

**The three outcomes.**
- **Restart.** The following datagrams continue from the candidate. The candidate starts a new segment, counted as `restarts`.
- **Late.** The following datagrams continue from the last datagram accepted before the candidate. The candidate is classified `late`, and nothing restarts.
- **Ambiguous.** Both hold, neither holds, or the file ends before any following datagram. It is counted as `restarts_ambiguous` and is an `ambiguous` transition.
  - With the candidate thresholds (more than 10 000 units back), a capture cannot satisfy both continuations, because the two expected values are more than 10 000 apart. The rule still states it, and a unit test of the resolution function checks it.

The receiver's rule, copied for `current_rule`, keeps its own behaviour and counts a restart at once.

The flow-level counts (D4) resolve jumps over the whole flow. The models (D5) resolve them within each subsequence, with the same rule.

- *Alternative: trust the joint jump, as the receiver does.* Discarded: the user asked to tell a late datagram apart.
- *Alternative: a longer lookahead.* The bound of 3 keeps the state small. A larger one may be revisited after real runs.

### D8. Conclusion and evidence level — Decision (experimental criteria)

**Distinct explanations.** The fitting models are grouped into distinct explanations. Two models are the same explanation when they have the same unit and the same partition of the datagrams. For example, `none` and `by_source_port` when the source port never changes are the same explanation.

**The rules, in order:**

| Situation | `conclusion` | `evidence` |
|---|---|---|
| fewer than 20 datagrams | `too_few_datagrams` | `insufficient` |
| no model fits | `no_explanation_fits` | `insufficient` |
| more than one distinct explanation fits, chains included (a separation counts only if interleaved, with at least 2 alternations in each direction, D5) | `several_explanations_fit` | `insufficient` |
| only the chains model fits | `compatible_with_interleaving` | `insufficient` |
| exactly one, but its model has `uncertain` transitions or forgotten gaps (D5) | `gap_limit_reached` | `insufficient` |
| exactly one, `per_record` with no separation | `single_sequence_per_record` | `conclusive` |
| exactly one, `per_datagram` with no separation | `single_sequence_per_datagram` | `conclusive` |
| exactly one, an attribute separation | `interleaved_by_source_port`, `interleaved_by_sampling_mode` or `interleaved_by_sampling_interval`, with `conclusion unit` | `conclusive` |

When the explanation is the same, the simplest separation names it, in the order none, source port, sampling mode, sampling interval, chains. An explanation named by chains is `compatible_with_interleaving`; one shared by chains and an attribute separation is named by the attribute.

**Loss cause.** Each flow also prints `loss_cause`:
- `none`: a conclusive explanation with no outstanding loss;
- `real_or_capture`: a conclusive explanation that still has outstanding loss. The pcap cannot tell whether the network, the exporter or the capturing host dropped it, so capture loss is named only here, when no other explanation remains;
- `undetermined`: evidence `insufficient`.

**Reported, not concluded.** Duplicates, late datagrams, wraps, restarts and ambiguous jumps are counts (D4, D7) and enter the conclusion only through the fit (D5).

**Experimental criteria.** The constants (coverage 9500 bp, at most 1 % overlaps, uncertain and ambiguous transitions, 3 datagrams per subsequence, 2 alternations in each direction for interleaving, 20 per flow, 64 gap ranges per subsequence, 32 detailed flows) are judgement calls. They are not tuned on synthetic captures alone. They are module constants, printed at the start of the section as experimental (D9) and documented in the README, to be revised after the author's first real runs.

- *Alternative: rank models by losses or by a likelihood score.* Discarded: it would pick an explanation where the data do not decide.

### D9. Output: compact by default, full with `--detail` — Decision

**Line format.** Every line is `label: value`.
- The label uses only `[a-z0-9_/ ]`.
- The value is one of: digits; one code of the closed vocabulary; or one or more `name=digits` fields separated by spaces, with names in `[a-z0-9_]` (the gap ranges carry digits, as `ahead_1_30`).
- Tests check every line against that grammar and the vocabulary.

**Start of the section**, always printed:
- `netflow/5 sequence criteria: experimental`;
- one `netflow/5 sequence criterion <name>: <number>` line per D8 constant, and `max_detailed_flows`.

**Per file**, always printed: `netflow/5 sequence file F totals:` with fields over all its flows, detailed or not:
- `flows`, `flows_detailed`, `flows_not_detailed`;
- `flow_limit_reached` (0 or 1), `untracked_datagrams`, `untracked_records`;
- `datagrams` and `records`, including those of untracked flows, and `apparently_lost_records_current_rule`, which covers the tracked flows only;
- `apparently_lost_records_current_rule`, here and per flow, is the rule's net loss clamped at 0, as the existing `lost_flows` line prints it: late datagrams take flows back, so the net value can be negative, for example for an exporter that advances per datagram. `out_of_order` (with `--detail`) shows them;
- `duplicates`, `late`, `restarts`, `restarts_ambiguous`.

**Per detailed flow, compact (default):**
- `... flow K counts: datagrams=… records=… apparently_lost_records_current_rule=…`
- `... flow K gaps: first=… zero=… ahead_1_30=… ahead_31_1000=… ahead_1001_1000000=… ahead_over_1000000=… behind_1_30=… behind_31_10000=… behind_over_10000=…`
- `... flow K anomalies: duplicates=… cross_port_identical=… sequence_reused=… late=… uptime_back=… uptime_back_over_60s=… restarts=… restarts_ambiguous=… sequence_wrap=… uptime_wrap=…`
- one line per model, for example:
  - `... flow K model per_record none: subsequences=1 apparently_lost_records=0 coverage_bp=10000 unexplained_bp=0 fits=1`
  - `... flow K model per_datagram none: subsequences=1 apparently_lost_datagrams=0 coverage_bp=10000 unexplained_bp=0 fits=1`
  - `unexplained_bp` is ⌊10 000 × (`overlap` + `uncertain` + `ambiguous`) ÷ moves⌋, 0 without moves. It is shown so that `fits=0` with `coverage_bp=10000` can be read; the fit still compares the same counts with 1 % (D5), unchanged;
  - the chains lines are labelled `model per_record chains heuristic` and `model per_datagram chains heuristic`;
- `... flow K conclusion: <code>`, `... flow K evidence: conclusive|insufficient` and `... flow K loss_cause: <code>`, plus `... flow K conclusion unit: per_record|per_datagram` when the conclusion names an interleaving.

**With `--detail`**, also, per flow:
- the current rule's `out_of_order` and `restarts`;
- per model, one or more `... flow K model <unit> <separation> reason: <code>` lines, from a closed vocabulary. For a model that does not fit, each failing condition of D5, in this order: `no_datagrams`, `coverage_below_min`, `resets`, `unexplained_above_max`, `short_subsequence` (a subsequence or chain under 3 datagrams), `unmodelled`. For a fitting model: `not_interleaved` (a separation that does not count as an explanation, D5), `gap_limit` (uncertain transitions or forgotten gaps, D8), or else `fits`. The reasons read the same conditions as the fit and decide nothing;
- per model, `resets`, `overlaps`, `uncertain`, `uncertain_start`, `ambiguous`, `cross_port_identical`, `unmodelled`, `gaps_forgotten`, `interleaved` (0 or 1) and `fragments` (chains);
- per subsequence, up to 8, in order of first appearance, with the rest added up as `other`: `datagrams`, `records`, the losses in the model's unit and `loss_bp` (⌊10 000 × lost ÷ (received + lost)⌋).

The detail lines follow the compact block of each flow: `... flow K current_rule: …`, then per model `... flow K model <unit> <separation> detail: …` and `... flow K model <unit> <separation> subsequence N|other: …` (chains keep `heuristic` in the label). Removing them from the `--detail` output gives the compact output exactly; a test checks it.

Values that separate subsequences are never printed.

**Flows not detailed** are counted in the file totals only.

**Sharing the results.** To share the results of the NF3 diagnostic, only the `netflow/5 sequence` section is shared. The census lines before it are kept intact and are not shared: they hold, for example, the exporter's sampling values (NF1), which the section never prints.

**What the codes mean, and what they do not.**
- `evidence: conclusive` means that exactly one explanation meets the experimental criteria defined here (D5, D8). It does not demonstrate how the exporter works inside.
- `loss_cause: none` means that the selected model finds no gaps in the capture. It does not guarantee that nothing was lost: a loss the model's unit cannot see, or one outside the capture, is not ruled out.

**What never appears:**
- addresses, ports, engine values, sampling values;
- digests, of payloads or of model partitions;
- file names or paths;
- absolute timestamps, payload bytes.

- `--detail` is the only option accepted. Any other argument starting with `-` is a usage error, as today.
- *Alternative: everything always.* Discarded (review): several hundred lines per flow are hard to read. The detail is there when the author needs it.

### D10. Which flows are detailed — Decision

At most 32 flows per file are detailed. The choice is deterministic, made at the end of the file:
1. flows with any anomaly first: apparent loss by the current rule, duplicates, identical datagrams from another port, reused sequences, late datagrams, `sys_uptime` decreases, wraps, restarts, ambiguous jumps, or a conclusion other than a lossless `single_sequence_per_record` (which covers the losses of the explaining model);
2. among them, more anomaly counts first. The score is the sum of the D4 anomaly counts (`cross_port_identical` included), plus 1 for apparent loss by the current rule, plus 1 for a conclusion other than a lossless `single_sequence_per_record` (ambiguous conclusions, no explanation, only chains, the gap limit), plus 1 for each diagnostic limit or uncertainty reached by any model: `unmodelled` datagrams, `uncertain` transitions, `uncertain_start` transitions;
   - forgotten gaps give priority through the conclusion (`gap_limit_reached`, or a lossy conclusion), not through every model: the per-datagram models of a per-record exporter forget gaps in any long flow;
   - untracked flows cannot be detailed; they show in the file totals (`flow_limit_reached`, `untracked_datagrams`, `untracked_records`);
3. then by flow number.

- **Apparent loss without an explaining model.** The apparent loss used here is always the current rule's. When the conclusion has no single explaining model (`several_explanations_fit`, `no_explanation_fits`, `compatible_with_interleaving`, `too_few_datagrams`, `gap_limit_reached`), no model is chosen and no model's losses are read.
- *Found in implementation (group 4):* the losses of models that do not explain the flow are not anomalies. The per-datagram models of a per-record exporter always show losses, so counting them would make every flow anomalous.

The detailed flows are printed in flow-number order. The totals include every flow. The flows not detailed appear only in `flows_not_detailed`, with no number, so nothing distinguishes them.

### D11. Errors without content — Decision

Every error message is fixed text:
- usage: the usage line, without echoing any argument;
- `file N: unsupported file: <fixed reason>`;
- `file N: unreadable file` for a missing path or a read error;
- `internal error`, with no traceback, for any other exception, exit code 3.

N is the position on the command line. No message holds a path, a name, an `OSError` text, content or a digest.

- A truncated capture is not an error. It is counted by the existing lines and the census exits with 0.
- Tests use a file and a directory whose names contain a distinctive token, for each kind of error and for a truncated capture.
- *Alternative: let Python print its traceback.* Discarded: a traceback can carry a path.

### D12. Procedure and hypotheses — Hypothesis

**NF3, restated.** The Juniper firewall's `flow_sequence` counts exported flows per engine. It restarts only with the export process, and one export process writes each (exporter, port, engine) key.
- *Verify:* the author runs the diagnostic on a real capture.
  - NF3 is supported when the flows conclude `single_sequence_per_record` with `conclusive` evidence.
  - `single_sequence_per_datagram` refutes the per-flow count.
  - An `interleaved_by_*` conclusion refutes the single writer.
  - Anything `insufficient` leaves it open.
  - **Correction to the current NF3 text.** `docs/vendors/README.md` says that "about count − 1 lost per datagram would mean datagram counting". With the receiver's rule that is not what happens. An exporter that advances by 1 per datagram is behind the expected sequence: d runs 1 − count, …, −1, because the expected value does not move on an out-of-order datagram, and it catches up every `count` datagrams. The receiver counts those datagrams as out of order and takes their flows back, so its lost flows go negative (the census prints them as 0), never towards count − 1. A test of the existing lines records it. The NF3 row is corrected to say so; the receiver is not changed.

**NF6 (new).** Several export processes of one device, for example one per processing unit, write datagrams with the same engine values to the same collector port, each with its own sequence.
- *Verify:*
  - an `interleaved_by_source_port` conclusion with `conclusive` evidence on a real capture makes it plausible;
  - confirming it needs the exporter's configuration or documentation;
  - `compatible_with_interleaving` from the chains is never enough.

Both stay Pending in `docs/vendors/README.md`. No result of a real capture enters the repository; the author records only the conclusion.

**The procedure** (`docs/architecture.md`):
1. Capture with tcpdump to a classic pcap, filtered at capture time by the exporter, and note tcpdump's "dropped by kernel" count by hand.
2. Run the census. The existing lines are compared with the receiver after a replay (NF3, first check). The sequence section gives the diagnostic, and `--detail` gives the subsequences.

### D13. Known issue of the receiver, out of scope — Pending analysis

With an exporter that advances per datagram, the receiver's rule (`netflow/sequence.py`, `add-netflow-v5-input` D10) treats the gaps behind as out of order and gives back `count` flows for each such datagram.
- **The stored value is never negative.** The reception adds the outcome as `max(0, lost_flows + lost)` (`netflow/records.py`), and the database requires `lost_flows ≥ 0`.
- **Out-of-order datagrams can cancel real losses.** The sum is clamped at 0 per reception, that is per interval, so out-of-order datagrams can cancel real losses counted in the same interval. An exporter that advances per datagram shows 0 lost flows.
- **A counter at zero does not prove that there were no losses.**
- The same give-back happens with any datagram behind the expected sequence that does not fill a gap, for example a duplicate.

This change does not touch the receiver or any production component. The issue is recorded in `docs/vendors/README.md` beside NF3 as pending analysis. Whether and how to correct it depends on what the diagnostic finds on the real captures.

## Risks / Trade-offs

- [The experimental thresholds may misclassify real traffic] → The output prints them as experimental and gives every model's numbers beside the conclusion. When explanations tie, evidence is `insufficient`.
- [The chain heuristic can split one lossy sequence] → Chains are labelled heuristic, and their conclusion is never conclusive.
- [A late datagram mistaken for a restart, or the opposite] → D7 resolves only with coherent following datagrams. Otherwise it is ambiguous and counts against the fit.
- [Endpoint values held in memory by a tool that used to never extract them] → They become ordinals at once and are never formatted. A test scans output and errors for every address and port used. The replay tool does not request them.
- [A conclusion code read as a fact about the device] → The README says that conclusions are about the capture and are hypotheses until checked against the device's configuration.
- [Capture loss cannot be measured] → It is never concluded on its own. tcpdump's drop count is noted by hand.
- [More than 64 gaps in a subsequence] → The forgotten span marks what can no longer be told apart. Datagrams that touch it are `uncertain` and make the conclusion `gap_limit_reached`, never a confirmed overlap or a conclusive result.

## Data model and security impact

- **Data model:** none. No table, migration, setting or API changes.
- **Security and confidentiality:**
  - The tool stays offline (no socket) and standard-library only, and imports nothing from NetScanner.
  - Its output is aggregate: numbers, closed codes and named numeric fields.
  - Raw addresses and ports exist only in per-file memory, and digests only in per-flow memory.
  - Error messages carry no content, name, path or digest.
  - Tests use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and the lab's synthetic exporter only.

## Migration Plan

None: a standalone script, with the existing output lines unchanged. Rollback is reverting the commits.

## Open Questions

- Whether 32 detailed flows and a lookahead of 3 datagrams suit real captures. Answer after the author's first real run, from `flows_not_detailed` and `restarts_ambiguous`.

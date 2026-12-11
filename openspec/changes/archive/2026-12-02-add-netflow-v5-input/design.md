# Design

## Context

`add-sflow-analysis` delivered sFlow v5 traffic analysis in a separate `sflow` service. It covers:
- acceptance by agent address against the inventory and the scope;
- interval aggregates;
- deviations computed when reading;
- the API, the page and a coherence check against counter samples.

The evaluation network's flow exporter sends NetFlow v5. The receiver already recognises it and drops it as `other_protocol` (`netflow/5`).

Facts from the code and the earlier change that shape this design:

| Fact | Consequence |
|------|-------------|
| `sflow/aggregate.py` aggregates `FlowSample` objects of the sFlow decoder directly: frame length × the sample's rate, `Σ N(N−1)L²` | The aggregation depends on sFlow details. A common flow record model is extracted, and sFlow must keep its exact numbers (D2) |
| Acceptance relies on the agent address inside the sFlow datagram. Docker Desktop delivers datagrams on a published UDP port with the source address of its bridge gateway (measured in add-sflow-analysis D3) | NetFlow v5 carries no exporter address, and its source address is not reliable behind Docker Desktop. Attribution needs configuration (D5) |
| `classify` labels `netflow/5` only when the length is exactly `24 + 48 × count` | A truncated NetFlow v5 datagram would be `unknown`, not `malformed`. Classification must loosen, and the decoder must decide (D4) |
| The aggregates check `origin = 'inferred'` and `method = 'sflow-sample-scaling'` in the database | Unsampled NetFlow counts are another kind of value. The checks become a list of allowed (basis, origin, method) triples (D7) |
| NetFlow v5 flows last up to the exporter's active timeout (1800 s by default on common platforms) and are exported after they end | A flow's bytes can belong to intervals that are already closed (D8) |
| Polling stores observed SNMP octet counters per monitored interface, with wrap and restart rules | They are an independent reference for NetFlow bytes (D12) |
| The lab has `lab-srx-01` at 10.99.0.13, an anonymised Juniper firewall whose `ifIndex` values all fit 16 bits (1 to 773) | The generator can export as that device, and the 16-bit `ifIndex` values match real interfaces (D13) |

## Goals / Non-Goals

**Goals:**
- decode NetFlow v5 without ever crashing;
- attribute every datagram to a device explicitly, or drop it and count it;
- reuse the analysis without changing any sFlow number;
- keep the device's own counts apart from estimates;
- place flows in time honestly;
- count lost flows;
- check NetFlow against SNMP counters;
- a lab pattern where every number can be checked.

**Non-Goals:**
- NetFlow v9 and IPFIX (D15);
- a configured sampling rate;
- next hop, AS, masks, TCP flags and ToS;
- NAT awareness;
- alerts;
- configuring exporters;
- verification on Fortinet devices.

## Decisions

### D1. One receiver service for both protocols — Decision

The `sflow` service also listens on the ports of `NETSCANNER_NETFLOW_PORTS`: one port or one contiguous range of at most 8, `2055` by default. Compose publishes them on `NETSCANNER_SFLOW_BIND_ADDRESS` with a second `ports` entry. Each datagram is classified by its header, never by its port. `sflow/5` goes to the sFlow path and `netflow/5` to the NetFlow path, so either protocol is accepted on any listened port.
- **Kept:** the service name, its healthcheck, its settings and `NETSCANNER_SFLOW_PORTS`. Nothing an operator configured for sFlow changes.
- **Discarded: a separate `netflow` service.** It would duplicate the intake limits, the agent map, the interval handling and the retention, and would add a component without isolating anything new. RNF-07 is about independent kinds of components, and this is the same kind.
- **Discarded: renaming the service to `flows`.** That breaks deployments for a name.
- **Discarded: adding NetFlow ports to `NETSCANNER_SFLOW_PORTS`.** Port attribution (D5) needs ports that are distinct and published one to one. One contiguous range shared with sFlow would force sFlow and NetFlow ports to be neighbours.
- **Overlap.** The two settings must not share a port. Any port in both is refused at start-up, by every service that loads the settings, with an error that names both variables and the port: `port 2055 is in both NETSCANNER_SFLOW_PORTS and NETSCANNER_NETFLOW_PORTS`. A port number is a setting, not network data, so the message may show it. The deployment test checks the same case on the Compose files.
- **Migration note (README).** Until now NetFlow v5 was dropped on any sFlow port. An operator who points an exporter at a port of `NETSCANNER_SFLOW_PORTS` must:
  1. move that port to `NETSCANNER_NETFLOW_PORTS`;
  2. add `NETSCANNER_NETFLOW_EXPORTERS` with the exporter's inventoried address.

  Left in both settings, the services refuse to start. Left only in `NETSCANNER_SFLOW_PORTS` without an assignment, NetFlow keeps being dropped, now as `unknown_exporter` and no longer as `other_protocol`, and the receiver status says so.

### D2. Common flow record model — Decision

`netscanner/flows/model.py` defines what the aggregation reads:

| Field | sFlow flow sample | NetFlow v5 record |
|---|---|---|
| `exporter` | device of the agent (D5 of add-sflow-analysis) | attributed device (D5) |
| `input`, `output` | `ifIndex` (32-bit; "multiple" and "discarded" not attributed) | `input`, `output` (16-bit; 0 not attributed) |
| `src`, `dst`, `ip_protocol`, `src_port`, `dst_port`, `ethertype` | from the raw header, if decoded | `srcaddr`, `dstaddr`, `prot`, `srcport`, `dstport`; EtherType IPv4 |
| `bytes`, `packets` | frame length, 1 | `dOctets`, `dPkts` |
| `rate` | the sample's sampling rate | the header's interval if sampled (D6), else none |
| `basis` | `sampled` | `sampled` or `counted` (D6) |
| `span` | the receive instant | `first` to `last` in wall time (D8) |
| `drops` | the sample's drops | 0 (losses are per datagram, D10) |

The aggregator (`netscanner/flows/aggregate.py`, moved from `sflow/aggregate.py`) adds a record to the parts of its interfaces and keys:
- a `sampled` record adds `bytes × rate` bytes, `packets × rate` frames, and to V adds `rate × (rate − 1) × bytes² / packets`;
- a `counted` record adds `bytes` and `packets`, with V 0.

For an sFlow sample, `packets` is 1, so V's term is `N(N−1)L²`, the same as today. The protocol key is the same function for both sources: `tcp/<lower port>`, `udp/<lower port>`, `icmp`, `icmpv6`, `ip/<n>`, `ethertype/<hex>`. In NetFlow v5 the ICMP type and code sit in `dstport`, and the key ignores them.

**Proof that sFlow is unchanged.**
1. **Baseline (task 1.1).** Before any refactor, the current code records a baseline. It feeds the lab generator's intervals 0 to 14 (with the spike), a drop pattern and the decoder test datagrams through the decoder and aggregator, then reads the stored rows and the API responses and the coherence output. All of that is written to a JSON fixture in the tests.
2. **After the refactor.** The same input must give the same stored values and the same API values. Fields may only be added, and the test names the added ones explicitly.
3. **The existing sFlow tests** pass with unchanged expectations. A change to an sFlow test expectation is a review failure.

- **Discarded: a NetFlow-only aggregator beside the sFlow one.** Two copies of the top N, other bucket, key limit and interface handling would drift.
- **Discarded: converting NetFlow into fake sFlow samples.** A flow is not a sampled frame; its variance and basis differ.

### D3. NetFlow v5 decoder — Decision

`netscanner/netflow/decode.py` uses the standard library only, with the same discipline as the sFlow decoder.
- **Header**, 24 bytes:
  - `version` (5) and `count`;
  - `sys_uptime` (ms), `unix_secs`, `unix_nsecs`, `flow_sequence`;
  - `engine_type`, `engine_id`;
  - `sampling_interval`: 2 bits of mode, 14 bits of interval.
- **Record**, 48 bytes. Read: `srcaddr`, `dstaddr`, `input`, `output`, `dPkts`, `dOctets`, `first`, `last`, `srcport`, `dstport` and `prot`. Skipped without being kept: `nexthop`, `tcp_flags`, `tos`, `src_as`, `dst_as`, `src_mask`, `dst_mask` and the padding.
- **Malformed:**
  - `count` 0 or greater than 30;
  - a length other than `24 + 48 × count`, either truncated or with trailing bytes;
  - `version` not 5.

  A malformed datagram contributes nothing, like a truncated sFlow datagram. NetFlow v5 has no length field per record, so a partial datagram cannot be trusted record by record.
- **Records with impossible values** are skipped, counted on the reception record by reason, and the rest of the datagram is used:
  - `dPkts` 0 (`zero_packets`);
  - `dOctets` smaller than `20 × dPkts`, the minimum IPv4 header (`short_octets`).

  A record with `last` before `first` is not skipped: its counts are still the device's. D8 places it whole in the export interval and counts it as `flow_time_invalid`.
- Every value is bounded by its field width, and the decoder returns a value or a `DecodeError`; it never raises.

**Classification (`sflow/classify.py` and its copy in `flow_census.py`).** `netflow/5` becomes: the first 16 bits equal 5 and the datagram has at least 24 bytes. The exact length moves to the decoder, so a truncated NetFlow v5 datagram is counted as `netflow/5` `malformed`, not as `unknown`. The checks still do not overlap: sFlow's first 16 bits are 0, and NetFlow v9 and IPFIX carry 9 and 10. The agreement test between the census and the receiver covers the new cases.

### D4. Drops and decode outcomes — Decision

Drop reasons gain `unknown_exporter`, and the per-protocol drop row is used for NetFlow drops too. In order:

| Step | sFlow | NetFlow v5 |
|---|---|---|
| size, total rate | `too_large`, `rate_limited` | same |
| classification | `other_protocol` for v9, IPFIX, sFlow 2/4, unknown | same |
| attribution | `unknown_agent`, `ambiguous_agent`, `out_of_scope` | `unknown_exporter`, `out_of_scope` (D5) |
| per-device rate | `rate_limited` | `rate_limited`, the same `NETSCANNER_SFLOW_MAX_RATE_PER_AGENT` per exporter device |
| decoding | `malformed` | `malformed` |

- `flow_drops` records the protocol label of NetFlow drops (`netflow/5`) as well as of `other_protocol` drops. sFlow drops keep `''`, as before, so that no sFlow value changes; the database allows, per reason, only the protocols that reason can have.
- NetFlow drops also record the listen port. The port is a setting, not network data, and it tells the operator which port receives datagrams nobody claims. sFlow drops record no port (implementation note, group 2).
- It never records an address or a byte.

### D5. Exporter attribution — Decision (Inferred)

A NetFlow v5 datagram is attributed in this order:

1. **Port assignment.** `NETSCANNER_NETFLOW_EXPORTERS` is a list of `PORT=ADDRESS` or `FIRST-LAST=ADDRESS`, separated by commas, for example `2055=10.99.0.13`.
   - Every port must be one the service listens on, through either setting. No port appears twice.
   - `ADDRESS` is an IP literal, and it is resolved against the same agent map as sFlow (add-sflow-analysis D3): any address the inventory holds for a device, special addresses excluded, ambiguity by run, the most recent run winning, and scope by management address.
   - The resolution is refreshed with the agent map every 60 s.
   - An address that resolves to no device, or to an ambiguous one, attributes nothing. Datagrams on that port are dropped as `unknown_exporter`, and the receiver status shows the assignment's state as `unknown` or `ambiguous`.
   - A device outside the scope gives `out_of_scope`.
   - The setting holds addresses only, never names: a name is not unique, and an address can be checked against the inventory.
2. **Source address**, only when `NETSCANNER_NETFLOW_SOURCE_ATTRIBUTION` is `true` (default `false`) and the port has no assignment.
   - The UDP source address is used if it resolves in the agent map to exactly one in-scope device.
   - It is never used when it is a gateway of the container: every default gateway in `/proc/net/route`, read at start-up and with each refresh.
   - It is also never used when it lies in `NETSCANNER_NETFLOW_UNTRUSTED_SOURCES`, a list of addresses and ranges, empty by default.
   - It is useful where the source is preserved: the Docker Engine on Linux, whose published UDP ports keep the client address through NAT, and the lab network. It is useless behind Docker Desktop, which rewrites every source to its gateway (Confirmed in add-sflow-analysis D3). That rewritten address is excluded both as a gateway and because no device holds it.
3. **Nothing else.** The datagram is dropped as `unknown_exporter`. It is counted per port, and nothing of it is stored or logged.

**Origin of the attribution.** In sFlow the agent address is a field of the datagram, defined by the protocol, so attribution by it is observed: the standard gives that field this meaning, even though it is unauthenticated. In NetFlow v5 nothing in the datagram names the exporter. The attribution rests on an assumption no standard guarantees: that only that device sends to that port, or that the source address was not rewritten. It is therefore **inferred**. The reception record stores:
- the attribution method: `sflow-agent-address`, `netflow-port-assignment` or `netflow-source-address`;
- the evidence: the listen port, the assigned or source address and the address row it matched, with its run and source.

This is provenance of a separate group of fields: the device attribution. It does not change the origin of the values themselves (D7).

**sFlow on a port assigned to another device.** sFlow is always attributed by its agent address, which is a stronger fact than a configured port.
- If the agent's device differs from the port's assigned device, the datagram is accepted for the agent's device.
- The sFlow reception record counts `assignment_mismatch`, with the port, and the receiver status shows the count on that assignment, so the operator can correct the setting. An sFlow reception has no listen port, so the count per port is kept in its attribution evidence (`assignment_mismatch_ports`), only when there is a mismatch; otherwise that evidence stays empty, as before (implementation note, group 5).
- If the agent's address is unknown, it is still `unknown_agent`: the port assignment never rescues an sFlow datagram.
- **Discarded: dropping such datagrams.** That would discard well-identified data because of a configuration mistake.
- **Discarded: attributing them to the port's device.** That would override what the datagram states.

**Alternatives discarded for NetFlow.**
- `engine_id` as identity: it is a small number chosen by the platform, often 0, and not tied to the inventory.
- Matching record addresses against device addresses: it is a heuristic, and transit traffic does not involve the exporter's addresses.

**Hypothesis NF5.** On the evaluation host the exporter's datagrams arrive on the assigned port with the source rewritten, and port assignment is the only usable method there.
- *Verify:* the receiver status after a real replay or a real export shows the datagrams on the assigned port, attributed with `netflow-port-assignment`, and zero `unknown_exporter` on that port.

### D6. Sampling from the header — Decision

`sampling_interval` holds the mode in its two upper bits and the interval N in its lower 14:
- mode 0: none configured;
- mode 1: deterministic 1-in-N;
- mode 2: random 1-in-N;
- mode 3: reserved.

| Header | Basis | Values | Origin and method |
|---|---|---|---|
| N is 0 or 1, in any mode | `counted` | `dOctets`, `dPkts` as counted by the device | observed, `netflow-exporter-count`, for the part inside one interval (D7) |
| N ≥ 2, mode 1 or 2 | `sampled` | × N; V += `N(N−1)·dOctets²/dPkts` | inferred, `netflow-sample-scaling`, with the error `1.96·√V / bytes` |
| N ≥ 2, mode 0 or 3 | `sampled` | as above | inferred, and the reception counts `sampling_mode_unknown` |

- **Rate per datagram.** Like RF-25 for sFlow, each datagram's own interval is used. A change of the rate between datagrams is reflected per datagram, and the aggregate keeps the minimum and maximum rates.
- **Variance with sampled flows.** NetFlow gives the sum of the sampled packets of a flow, not their lengths. `N(N−1)·dOctets²/dPkts` is the variance term with every packet at the flow's mean length. It underestimates V when packet sizes vary within a flow. Under deterministic 1-in-N sampling, the random model is itself an approximation. Both points are stated in the method's assumptions.
- **No configured rate.** The header is the only source, as with sFlow.

**Hypothesis NF1, about the Juniper firewall.** When the Juniper firewall exports NetFlow v5 with sampling configured (`forwarding-options sampling` with `rate N`), its header carries mode 1 or 2 and interval N. When it exports every flow of its flow table without packet sampling, the header carries 0. The risk is a header with 0 while the device samples. Every value would then be N times too small and wrongly marked observed. How to check it:
1. The census (D14) prints the distribution of mode and interval values of the real capture, counts only. The author compares it with the exporter's configuration, which the author reads; no tool reads it.
2. The NetFlow-against-SNMP coherence (D12) on inbound rows: a median ratio Ê/Ĉ near 1 with a header of 0 confirms counting. A ratio stable near 1/N for some integer N > 1 refutes it.
3. If NF1 is refuted, a follow-up change adds a per-assignment configured rate. It is marked inferred, with method `configured-sampling-rate`, and the header's 0 is kept as evidence. This change does not add it, so that no assumed rate enters without evidence that it is needed.

**Why counted values are observed.** The data-provenance rule makes a datum observed when it is read from a device, or derived by a rule a standard guarantees. With a header that declares no sampling, `dOctets` and `dPkts` are counts the device made and sent. Adding the records of flows that lie wholly inside an interval is plain addition and assumes nothing. Those values are observed, with method `netflow-exporter-count`. Two caveats appear in the method's description, not in the origin:
- they hold only if the header is truthful (NF1);
- NetFlow v5 counts Layer 3 bytes (`dOctets`, IP header and payload), not frames (D12).

The device attribution of the reception remains inferred (D5); it is a separate group of fields.

### D7. Bases, origins and parts of a value — Decision

An aggregate row has one basis, with fixed origin and method:

| Basis | Source | Origin | Method |
|---|---|---|---|
| `sampled` | sFlow | inferred | `sflow-sample-scaling` (unchanged) |
| `sampled` | NetFlow | inferred | `netflow-sample-scaling` |
| `counted` | NetFlow | observed | `netflow-exporter-count` |
| `apportioned` | NetFlow | inferred | `netflow-uniform-apportioning` |

- An unsampled flow wholly inside interval t goes to t as `counted`.
- An unsampled flow that crosses boundaries goes to each interval as `apportioned`, in proportion to time (D8).
- A sampled flow that crosses boundaries is apportioned too. It stays `sampled`, because the stronger assumption, scaling, already makes it inferred, and its evidence records that it was apportioned (`apportioned_bytes`).

The database checks the allowed triples (source, basis, origin, method) per row.

**When reading**, a value over an interface, key or interval sums the parts of one source:
- its origin is `observed` only if every part is observed;
- otherwise it is `inferred`, and its evidence lists every part with its basis, method and bytes, and the observed share.

Values of different sources are never added together: a device that sends both sFlow and NetFlow appears twice, once per source. Adding them would double count the same traffic.

- **Discarded: one origin per source.** It would mark NetFlow counts as estimates, or apportioned bytes as facts.
- **Discarded: assigning flows only to their export interval.** See D8.

### D8. Flow time and intervals — Decision

**Wall time of a flow.** NetFlow v5 gives `first` and `last` in milliseconds of the exporter's `sys_uptime`. With `received_at` the time the receiver got the datagram:

`t(x) = received_at − ((sys_uptime − x) mod 2³²) / 1000`

The `mod 2³²` keeps uptime wraps, about every 49.7 days, harmless.
- **Anchor: the receive time.** Receive times are the timebase of sFlow and of SNMP polling, which the coherence check compares against (D12). They do not depend on whether the exporter's clock is synchronised. Network delay on one path is milliseconds against intervals of at least 60 s.
- **`unix_secs` and `unix_nsecs`.** They give the exporter's clock offset, `unix_secs + unix_nsecs·10⁻⁹ − received_at`. The reception record keeps its largest absolute value as `clock_offset_ms`, and the receiver status shows it. That is how they are used: as evidence about the exporter's clock, not as the anchor.
- **Discarded: anchoring on `unix_secs`.** An exporter without NTP would shift every flow by its error, silently.

**Placing a flow.**

| Option | Assessment |
|---|---|
| Whole flow in its export interval | Simple and needs no late writes. But with an active timeout of 1800 s against intervals of 300 s, a long flow's bytes all land in one interval. That makes false deviations and makes the per-interval comparison with SNMP meaningless. Discarded |
| Whole flow in its start or end interval | The same distortion. Discarded |
| **Spread in proportion to time over `[first, last]`** | Each interval gets `bytes × overlap / duration`, and the parts add up exactly to the flow, with the remainder of the integer division going to the last interval. The assumption is a constant rate within the flow, so the result is inferred (D7). **Chosen** |

- A flow with `first == last` goes whole to the interval of that instant, as `counted` if unsampled.
- A flow with `last` after the export time by more than 2 s, or with `last < first`, is invalid. Its bytes go whole to the export interval as `apportioned` (inferred), and the reception counts `flow_time_invalid`. These counts, `flow_span_exceeded`, `sampling_mode_unknown` and the records the decoder skipped are kept in the reception's per-reason counts (`skipped`), which the receiver status shows (implementation note, group 5).
- A flow longer than `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` + 60 s (default 1800 s, the timeout configured on the exporters) is counted as `flow_span_exceeded`. The part before that bound goes to the earliest interval inside it, so the total stays exact.

**Late parts without rewriting stored rows.** A flow exported in reception interval r can have parts in earlier intervals t < r.
- Aggregate rows are keyed by (reception, traffic interval `interval_start`, `ifIndex` or key, basis), and the reception keeps its own interval.
- A late part is a new row of the newer reception, pointing to the older traffic interval. Stored rows are never updated, and every part still traces to the datagrams it came from.
- Reading sums the rows of each traffic interval across receptions.
- For sFlow, the traffic interval always equals the reception interval.

**Provisional intervals.** A NetFlow traffic interval t can still receive parts until active flows that overlap it are exported: up to `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` + one interval after t ends.
- Readings mark such intervals `provisional`.
- Deviations skip them.
- The coherence check leaves them out with the reason `provisional`.

Memory stays bounded: per reception, the traffic intervals are at most `active_timeout / interval + 2`, and the key limit counts keys across them all.

### D9. Interfaces — Decision

NetFlow v5 `input` and `output` are 16-bit `ifIndex` values. They are matched with the `ifIndex` of the attributed device's interfaces, as with sFlow:
- the input interface counts the record as inbound, and the output interface as outbound;
- 0 is not attributed to any interface; it means local or unknown on common platforms;
- a value with no stored interface is kept by number and marked as not in the inventory;
- an interface whose `ifIndex` is above 65535 can never match. That limitation is documented, and its traffic shows up as numbers not in the inventory.

**Hypothesis NF2.** The Juniper firewall fills `input` and `output` with the SNMP `ifIndex` of its interfaces (lab: 1 to 773 for `srx-01`), and both are non-zero for transit flows.
- *Verify:* after a real replay, the share of the NetFlow interface rows marked "not in the inventory" is near 0, and the coherence check finds rows for the interfaces whose counters polling reads.
- A high share means another numbering, for example indexes of logical units. It is recorded per vendor, model and firmware in `docs/vendors/README.md`.

### D10. Losses from `flow_sequence` — Decision

`flow_sequence` is the sequence number of the first flow in the datagram, counting flows. Per (device, listen port, `engine_type`, `engine_id`), the receiver expects the next datagram at `flow_sequence + count`, modulo 2³². With d the difference between what arrived and what was expected:

| Case | Effect |
|---|---|
| 0 < d ≤ 1 000 000 | `lost_flows += d` on the reception record |
| d is 0 | normal |
| d < 0 and \|d\| ≤ 10 000 | `out_of_order`, not a loss |
| larger jumps, or `sys_uptime` more than 60 s lower than the previous datagram's (a late datagram is only a little older, and a wrap is not a decrease) | `exporter_restarts`, no loss |

- The aggregates of a reception with `lost_flows > 0` carry the flag `flows_lost`. What was lost cannot be estimated, because the size of the lost flows is unknown.
- The receiver status shows lost flows per exporter and interval.

**Hypothesis NF3.** The Juniper firewall's `flow_sequence` counts exported flows, not datagrams, per engine, and it restarts only with the exporting process.
- *Verify:* the census (D14) computes lost flows from the capture independently. A clean loopback replay must give the same count in the receiver.
- A loss of about `(count − 1)` per datagram on a capture without gaps means datagram counting, which is then documented and handled.

**Hypothesis NF4.** The Juniper firewall's flows respect its configured active and inactive timeouts, and `first` and `last` are consistent with `sys_uptime`.
- *Verify:* after a real replay, `flow_time_invalid` and `flow_span_exceeded` are 0 or negligible, and `clock_offset_ms` is stable.

### D11. API, deviations and web — Decision

**Traffic endpoints** add fields; no field is removed or renamed.
- Every value gains `source` (`sflow`, `netflow`), `basis` or the `parts` list, `origin`, `method` and, for NetFlow, `provisional`.
- Every device entry gains `attribution`: method, origin and evidence summary.
- `sample`-related fields are null where a part has no samples. For a counted part, the samples are replaced by `flows`.
- `GET /api/traffic/top` reads one source at a time, with `source=sflow` (the default, so existing calls are unchanged) or `source=netflow`, because values of different sources are never added together (implementation note, group 6).
- `GET /api/traffic/status` adds per interval:
  - the port assignments with their resolution state (`resolved`, `unknown`, `ambiguous`, `out_of_scope`) and `assignment_mismatch` counts;
  - drops per reason, protocol and port;
  - lost flows, out-of-order datagrams, exporter restarts and the clock offset per NetFlow exporter.

**Deviations** use the same rule, per source, on that source's series.
- The method is `sflow-mean-deviation` (unchanged) or `netflow-mean-deviation`.
- The minimum-samples condition applies to sampled values. For sampled NetFlow, the samples are the sampled packets, `Σ dPkts`.
- It does not apply to counted or apportioned values, which have no sampling error.
- Provisional intervals are never evaluated.

**Web.** Each value carries two marks:
- the source, `sFlow` or `NetFlow`;
- the origin: "observed" for counted NetFlow and counter samples, "estimated" for sampled or apportioned values. A mixed value shows the observed share.

The device attribution states its method, and NetFlow says "inferred, by port" or "inferred, by source address". Provisional intervals are shaded in the chart and marked in its table. The receiver status gains the NetFlow assignments, drops per port and losses. All text is in es/en.

### D12. Coherence of NetFlow with SNMP polling — Decision

`python -m netscanner.sflow.coherence` keeps its current behaviour and output for sFlow, which is the default. It gains `--source netflow --counters snmp`. Per device, interface, direction and non-provisional interval t:
- **Ê** is the NetFlow bytes of t, all parts summed.
- **Ĉ** is the SNMP octet increase over t, `ifHCInOctets` for inbound and `ifHCOutOctets` for outbound, or the 32-bit counters where polling uses them.
  - It is computed by integrating the polling rates between consecutive samples over t. Those rates come with polling's wrap, restart and unreliable-counter rules.
  - Where the rates cover less than 90 % of t, the row is left out as `incomplete_counters`.
- The errors printed:
  - `e = (Ê − Ĉ) / Ĉ`, the raw relative error;
  - `e₂ = (Ê + 18·P − Ĉ) / Ĉ`, with P the NetFlow packets of t and 18 bytes of Ethernet header and FCS per packet. NetFlow v5 counts Layer 3 bytes, and the interface counters count frames.
  - For sampled NetFlow, the bound `b = 1.96·√V / Ê`. For counted data there is no sampling bound.
- **Left out, and counted:**
  - no polling of that interface;
  - incomplete counters;
  - a counter decrease or a restart (polling's reasons);
  - Ĉ of 0;
  - provisional intervals.
- **Whole-range row** per interface and direction, and **a summary** per direction: rows compared, median `e`, median `e₂`, and the share of rows with |e₂| ≤ 5 %, or ≤ b when sampled.
- **Output** like today: devices, interfaces and intervals numbered only. No name, address, `ifIndex`, time or byte count.

**Interpretation on a firewall.** The exporter exports what passes through its flow table. Expected effects, almost all negative:

| Effect | Sign and size |
|---|---|
| Layer 2 overhead | Ê below Ĉ by about 18 / mean packet size: 1–2 % at 1000–1500 B, 28 % at 64 B. Corrected by `e₂`. 802.1Q adds 4 B per tagged frame, not corrected |
| The firewall's own traffic (management, routing protocols, its VPN endpoints) | Counted by the interfaces, never by the flow table; negative, small on transit interfaces |
| Packets denied before a session exists, and screens or attacks dropped | Negative; it grows during scans or attacks |
| Non-IP frames (ARP, LLDP, STP) | Negative, very small |
| Encapsulation: IPsec tunnels | Flows refer to the tunnel interface. The physical interface counts ESP with its extra headers. Large negative on the physical interface, and no SNMP-polled match on the tunnel one unless it is monitored |
| Export coverage | If export is configured on only some ingress interfaces, the outbound side of an interface is partial. Inbound rows are the main result, as with sFlow |
| Header lies about sampling (NF1) | A stable ratio near 1/N |
| Window | Polling period against interval boundaries. Integrating the rates makes it a smoothing effect, not a shift |

**Reading the results:**
- Inbound rows with median `e₂` within a few percent below 0, and a stable spread, mean that the counts and the counters agree up to the firewall's own and denied traffic.
- A large negative median on one interface only points to encapsulation or partial export there.
- A ratio Ê/Ĉ stable near 1/N refutes NF1.
- Positive errors beyond a few percent are not expected from any effect above. They point to a wrong `ifIndex` mapping (NF2) or a wrong attribution (D5).

**Discarded: comparing NetFlow with sFlow counter samples.** The exporter of the evaluation network sends no sFlow. SNMP polling is the reference that NetScanner already has for every monitored interface.

### D13. Lab generator — Decision

`lab/sflow/netflow.py`: standard library only, in the same image as the sFlow generator (`netscanner-sflowgen:local`), with `CMD` overridden.
- **Service `lab-netflow`**, with `network_mode: service:lab-srx-01`, so its datagrams leave from 10.99.0.13 without spoofing.
- **Targets:** `sflow:2055` (the NetFlow port), assigned to 10.99.0.13 in the lab's `NETSCANNER_NETFLOW_EXPORTERS`. With `NETFLOW_GEN_SECOND_TARGET`, it also sends a probe stream (one flow per interval, its own engine id) to the sFlow port, which has no assignment, where the lab enables source attribution. The lab network is not NATed, so the source 10.99.0.13 is preserved. Implementation note, group 8: the design first said a second NetFlow port, 2056; Compose publishes the NetFlow ports from the host's variables, not from the lab file, so a lab-only second port would make the listened and the published ports differ. The sFlow port also shows that the protocol is decided by the header, not by the port.
- **Pattern per 60 s interval:**
  - fixed flows between documentation addresses, through two `ifIndex` values of `srx-01`;
  - flows wholly inside an interval and flows that cross a boundary, with known overlaps;
  - TCP, UDP and ICMP;
  - one spike interval after a configurable number of regular ones;
  - one datagram withheld every K, to produce known lost flows;
  - an unsampled header by default, and a header with mode 1 and interval N through `NETFLOW_GEN_SAMPLING`.
- The pattern comes from code, so the tests compute every expected aggregate, part and loss exactly.
- The same code builds the decoder test datagrams: valid, truncated, with an inconsistent `count`, with trailing bytes, with `count` 0 and 31, with impossible records and with sequence gaps. It also writes the census tests' pcaps.
- `srx-01`'s SNMP data is not modified. The manifest lists the generator as synthetic.

### D14. Census tool — Decision

`scripts/flow_census.py` adds fixed lines:
- `netflow/5 records`, `netflow/5 malformed_datagrams`, `netflow/5 invalid_records`;
- `netflow/5 lost_flows`, `netflow/5 out_of_order`, `netflow/5 exporter_restarts`.

Sequences are tracked per source address and engine internally, and the key is never printed. It also prints `netflow/5 sampling mode M interval N: count` for each distinct pair, at most 8 lines, with the rest added up as `netflow/5 sampling other`.
- The mode and interval are settings of the exporter, not addresses, ports or content. They are what NF1 needs.
- The output format stays `label: number` and is tested like today.

`scripts/flow_replay.py` is unchanged: it sends payloads to one loopback port, which is the assigned port. A capture with several exporters would be attributed to one device. The procedure says to capture one exporter at a time, filtering by its address at capture time.

**Procedure with a real capture**, extending add-sflow-analysis D13. As before, it is run by the author outside the repository, and nothing of the capture or its results enters the repository or any AI tool.
1. Run the census to check NF1 (sampling values) and NF3 (lost flows).
2. Replay to a stack whose `NETSCANNER_NETFLOW_EXPORTERS` assigns the replay port to the exporter's inventoried address, with the speed at 1 for coherence.
3. Read the receiver status for NF2, NF4 and NF5.
4. Run `coherence --source netflow --counters snmp`. Polling must have covered the same period: the capture and the polling must overlap in the author's own stack, so this check is done on a live export rather than on a replay of an old capture.
   - With a replay of an old capture, only the internal checks apply (census against receiver, attribution, interfaces); the SNMP comparison does not.

### D16. What the configuration log says about addresses — Decision (added in review)

Every service logs its settings at start-up (`configuration loaded: …`). The log shows `sflow_bind_address='127.0.0.1'` even when Compose publishes the ports on another host address. That value is the default, because Compose uses `NETSCANNER_SFLOW_BIND_ADDRESS` only to publish and does not pass it to any container. The log is misleading: it reads as the address the service receives on.
- **What gets logged now.**
  - `sflow_bind_address` and `web_bind` are left out of the generic settings line.
  - `sflow` logs one line of its own at start-up:
    `flow receiver listening inside the container on 0.0.0.0, UDP ports sflow=6343 netflow=2055; host publishing is set by Compose (NETSCANNER_SFLOW_BIND_ADDRESS) and is not visible here`.
  - It names no host address, because the process cannot know the published one.
  - It is a fixed format, tested with the defaults and with other ports.
- **Discarded: passing the host address into the container to log it.** It would write the operator's real network address into container logs on every start, for a value the process does not use.
- **Discarded: removing the field.** The deployment check and the documentation use it as the single setting of the host address.
- **Unchanged:** no file in the repository holds a real address. Tests use 127.0.0.1 and documentation addresses.

### D15. NetFlow v9 and IPFIX — next step (Pending, out of scope)

What a later change needs on top of this model:
- **Templates.** A cache per exporter device, listen port, source id (v9) or observation domain (IPFIX), and template id, bounded in number and size, with a timeout. Data sets without their template are counted as `template_missing` and dropped, never buffered without bound.
- **Fields.** Information elements mapped to the flow record model of D2:
  - 8/27 and 12/28 for addresses, 7 and 11 for ports, 4 for the protocol, 10 and 14 for interfaces (32-bit);
  - 1 and 2 for bytes and packets, with 85 and 86 for totals;
  - 21/22 for uptime times, or 150 to 155 for absolute times.
- **Sampling** from options templates: IE 34 and 35 in v9; IE 305 and 306, or 34, in IPFIX. The rate is associated with the flows by sampler id. Each value is inferred if sampled, observed if not, as in D6.
- **Attribution** as in D5. IPFIX observation domains and v9 source ids are not exporter identities.
- **Losses.** IPFIX sequence numbers count data records, and v9 sequence numbers count packets. Each needs its own rule.
- Classification and the census already recognise both.

## Data model and security impact

- **Migration 0009:**
  - `sflow_receptions` → `flow_receptions`. `agent_address` becomes `exporter_address`. New columns: `protocol` (`sflow/5`, `netflow/5`), `listen_port`, `attribution_method`, `attribution_origin`, `attribution_evidence` (JSONB, validated), `flows`, `lost_flows`, `out_of_order`, `exporter_restarts`, `clock_offset_ms` and `assignment_mismatch`.
  - The unique key becomes (device, protocol, exporter address, listen port, interval).
  - Existing rows get `sflow/5`, `sflow-agent-address`, `observed` and a null port.
  - `sflow_drops` → `flow_drops`, with `listen_port` (NetFlow drops only). The protocol allowed depends on the reason (D4).
  - Aggregates gain `interval_start` (traffic interval), `basis`, `flows` and `apportioned` (a sampled row holding parts of flows spread over intervals), with checks on (basis, origin, method). The unique keys include them, with NULLs not distinct. `interval_start` is NULL when the traffic interval is the reception's own, which is always the case for sFlow; reading uses the reception's interval then. Existing rows get `sampled` and NULL, so the migration rewrites no data (implementation note, group 2).
  - `sflow_counter_samples` is unchanged.
  - Downgrade is possible only while there are no NetFlow rows; it refuses otherwise and says so.
- **Registry and `docs/provenance.md`:** the new methods `netflow-sample-scaling`, `netflow-exporter-count` (observed), `netflow-uniform-apportioning`, `netflow-mean-deviation`, `netflow-port-assignment` and `netflow-source-address`, and the attribution method `sflow-agent-address`.
- **New settings:** `NETSCANNER_NETFLOW_PORTS` (default 2055), `NETSCANNER_NETFLOW_EXPORTERS` (empty), `NETSCANNER_NETFLOW_SOURCE_ATTRIBUTION` (false), `NETSCANNER_NETFLOW_UNTRUSTED_SOURCES` (empty) and `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` (1800, between 60 and 3600). They go in `.env.example` and the Compose environment; the API reads the active timeout for provisional intervals. The assignments name addresses of the operator's network, so they live in `.env` only, never in the repository.
- **Security:**
  - One more UDP listener, published on the same bind address as sFlow, loopback by default.
  - NetFlow v5 has no authentication either: anyone who reaches an assigned port can inject traffic attributed to that device. The README advises a firewall rule per exporter address and port.
  - Nothing of dropped datagrams is kept. Of accepted records, only what sFlow already keeps is kept.
  - The service still sends nothing and needs no credential.

## Risks / Trade-offs

- [The header declares no sampling while the device samples (NF1)] → values N times too small and marked observed. The census and the SNMP coherence detect it, and a follow-up change adds a configured rate.
- [An assigned port receives datagrams from another device (misconfiguration, or a second exporter behind the same port)] → its traffic is attributed to the assigned device. The attribution is shown as inferred, with its port; one port per exporter is documented; source attribution, where the source is preserved, gives a second check.
- [Apportioning assumes a constant rate within a flow] → bursts are smeared over the flow's span. It is marked inferred; counted parts are kept apart; short active timeouts reduce it, and the README recommends 60 s.
- [Late parts make recent intervals change] → provisional marking; deviations and coherence skip them.
- [Larger and more varied flow volumes from a firewall] → the key limit, top N and retention apply unchanged. Per-record processing is about 30 records per datagram.
- [The table rename breaks external queries] → there are none outside the repository. The migration keeps data, and the CHANGELOG states it.
- [sFlow results change by accident in the refactor] → the baseline fixture of D2 and the unchanged sFlow tests.

## Open Questions

None blocking. NF1 to NF5 are hypotheses to be checked with the procedure of D14 and recorded in `docs/vendors/README.md`.

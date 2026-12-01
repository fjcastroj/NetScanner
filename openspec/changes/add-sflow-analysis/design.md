# Design

## Context

Iteration 4 (OE5) adds traffic analysis with sFlow v5. Its requirements
exist only in the project context so far: RF-23 to RF-27 [E], plus RNF-04
("validate all input including sFlow datagrams; malformed data never crashes
a process") and RNF-07 (an sFlow collector among the independent
components). `openspec/config.yaml` left two decisions open for this
iteration: "sflowtool or own parser" and the chart library.

Facts from the code and the project that shape this design:

| Fact | Consequence |
|------|-------------|
| Provenance (RF-28) references an SNMP query and a run, and the store rejects data without one | sFlow data needs its own source record: the reception record of an agent and interval (D6) |
| Every inventory datum is keyed by device; `device_addresses` holds each device's management address and every address of its own IP-MIB address table; the scope lives in the discovery settings | The receiver can accept only inventoried devices inside the scope, matching the agent address with any of the device's addresses, without new configuration or queries (D3) |
| Polling already derives observed and inferred rates from counter samples, with wrap and reset rules | Counter samples from sFlow reuse those rules for 64-bit counters (D7) |
| The deployment test and the stack test assert that only `web` publishes a port | Publishing the sFlow UDP port is an explicit, tested exception (D2) |
| A capture test on this workstation showed that Docker Desktop delivers datagrams on a published UDP port with the source address of its bridge gateway | Acceptance relies on the sFlow agent address; the source address is kept only as an unreliable value (D3) |
| The lab network `netscanner-lab` is internal, and each lab device has a fixed address | A generator can send from `lab-sw-01`'s own address by sharing its network namespace (D11) |
| Polling and the views compute rates and staleness when reading | Deviations are computed when reading too (D9) |

## Goals / Non-Goals

**Goals:**
- a separate, hardened receiver that accepts only known agents;
- a decoder that never crashes;
- bounded storage of interval aggregates only;
- estimates that always say they are estimates and what they rest on;
- a simple, explainable deviation rule;
- an API and a page;
- a synthetic lab that lets every number be checked.

**Non-Goals:** NetFlow, IPFIX, J-Flow; raw headers; alerts; configuring
devices; validation beyond one real capture replayed by the author
(D13).

## Decisions

### D1. A separate `sflow` service with its own parser — Decision (closes the sFlow decision in `openspec/config.yaml`)
New package `netscanner.sflow`, run as `python -m netscanner.sflow` in its
own Compose service, from the backend image, as a non-root user, after
`migrate`, with a health check based on a heartbeat file like the
collector's. It uses an asyncio `DatagramProtocol`. It does not import the
SNMP client or the credential store, and the architecture test asserts
this.

**Parser:** our own, pure Python, standard library (`struct`), with an
explicit bounds check before every read.

Alternatives:
- **sflowtool** (discarded): a C binary to build and pin in the image, with
  a text output to parse again, run as a subprocess. It would not let the
  service reject a field it cannot trust before it is used, and RNF-04
  requires exactly that.
- **A Python sFlow library** (discarded): no maintained package covers sFlow
  v5 with the bounds checks needed, and adding one would hide the parsing
  that the tests have to prove.
- **Receiving in the collector** (discarded): the collector polls devices on
  a schedule. A flood of datagrams must never delay SNMP, and RNF-07 lists
  the sFlow collector as a component of its own.

### D2. Listening ports and published ports — Decision (changed in review)
- **Ports.** `NETSCANNER_SFLOW_PORTS` holds one port or one contiguous range
  of at most 8 ports, between 1024 and 65535, 6343 by default. Nothing in the
  code is fixed to 6343 except that default: the evaluation network will use
  another port. The service listens on the same numbers inside its
  container. Compose publishes
  `${NETSCANNER_SFLOW_BIND_ADDRESS:-127.0.0.1}:${NETSCANNER_SFLOW_PORTS:-6343}:${NETSCANNER_SFLOW_PORTS:-6343}/udp`,
  so one variable decides both what is listened to and what is published.
  The lower limit keeps the non-root service off privileged ports. The usual
  flow ports (2055, 4739, 6343, 9995) are all above it.
- **Why a port or a range, not any list.** A Compose port mapping accepts a
  single port or a contiguous range from a variable, but not an arbitrary
  list, and the service listens on what the setting says. Host ports that
  are not contiguous are published, with an operator's override file, onto
  the one port the service listens on. The README shows one, and the
  deployment test's check accepts such a file only when every entry is UDP
  and ends on a configured port.
- **Bind address.** `NETSCANNER_SFLOW_BIND_ADDRESS` defaults to loopback,
  like `NETSCANNER_WEB_BIND`. An operator who points devices at the server
  sets the server's address. The README and `.env.example` document both
  variables.
- **The deployment test** changes explicitly from "only `web` publishes a
  port" to "only `web` (TCP) and `sflow` (exactly the UDP ports of
  `NETSCANNER_SFLOW_PORTS`, same numbers inside, nothing else)". It runs
  with the default, with 2055 and with `6343-6344`, and fails, naming the
  port, if `sflow` publishes anything not configured or any TCP port. The
  stack test checks the same at run time.
- **Justification.** sFlow is pushed by the devices, so the receiver must be
  reachable from them. There is no way to receive it through the web
  service, and a reverse proxy cannot carry UDP datagrams. The exception is
  limited to the configured UDP ports of one service, bound to loopback
  unless the operator decides otherwise. Datagrams that are not sFlow v5
  from an inventoried agent in scope are dropped (D3, D14). The lab never
  publishes them: the generator reaches the service on the internal lab
  network.

### D3. Acceptance — Decision (changed in review)
Applied in this order, each with a drop reason counted per interval:
1. **Size.** More than `NETSCANNER_SFLOW_MAX_DATAGRAM_BYTES` (9216 by
   default, from 512 to 65535; a jumbo frame) is dropped as `too_large`.
2. **Total rate.** One token bucket for the service
   (`NETSCANNER_SFLOW_MAX_RATE`, 5000 datagrams/s by default). Over it,
   `rate_limited`.
3. **Protocol.** The header must be sFlow version 5. Other flow protocols
   are recognised and dropped as `other_protocol` (D14). Fewer than 8
   readable bytes is `malformed`.
4. **Agent.** The agent address in the sFlow header must be one of the
   addresses the inventory holds for a device, as described below
   (`unknown_agent`). It must not be held by two devices seen in the same
   run (`ambiguous_agent`), and the device must be in scope
   (`out_of_scope`).
5. **Agent rate.** One token bucket per agent address
   (`NETSCANNER_SFLOW_MAX_RATE_PER_AGENT`, 500/s by default). Over it,
   `rate_limited`.

**The UDP source address decides nothing.** It is recorded in the
reception record as the last source seen, marked as unreliable, and is
never used to identify a device or to rate-limit. That is why the per-agent
bucket is keyed by the agent address and applied after step 4.

**Why not the source address** (finding of the capture test of 2026-11-30):
- **Docker Desktop.** On this Windows workstation, a test datagram sent to a
  UDP port published by Docker Desktop reached the container with the source
  address of the gateway of Docker's default bridge network, not the
  sender's. Docker Desktop (Windows and macOS) forwards published ports
  through its own proxy in the virtual machine, so every sender looks the
  same to the container. A rule on the source address would reject every
  device, or accept anything if the gateway were allowed.
- **Docker Engine on Linux** (the intended single-server deployment)
  publishes ports with NAT rules that normally keep the original source
  address. It still rewrites it in some set-ups: the userland proxy (used,
  for example, for traffic from the host itself or with
  `"iptables": false`), or other NAT in front of the server. **Hypothesis
  S3:** on the evaluation server, the source address reaches the container
  unchanged. Verify by comparing the recorded source address with the agent
  address of an accepted device. It is not needed for acceptance, only to
  know whether the recorded value can be trusted there.

**The agent address does not authenticate either.** It is a field that the
sender writes. Any host that can reach the port can send datagrams with the
agent address of a known device, and they will be accepted as that
device's. sFlow v5 has no authentication or integrity. So acceptance only
keeps out what is clearly not ours: unknown agents, agents outside the
scope, other protocols, floods. It never proves who sent a datagram. The
README says so, and advises restricting the published port to the devices'
addresses with a host firewall. The page shows estimates as received data,
never as verified facts.

**Agent addresses: every address the inventory holds for a device**
(changed in the second review). The agent address is compared with all the
addresses stored for each device, not only the management one.
- **What discovery stores today.** `device_addresses` already has two
  sources per device:
  - `management`: the address the device answered SNMP on;
  - `address_table`: every row of the device's own IP-MIB
    `ipAddressTable`, or `ipAddrTable` when the first is missing or empty.
    Discovery queries them in every run. They include loopbacks, VLAN
    interfaces and routed interfaces, which are the usual sFlow agent
    addresses.

  So no new SNMP query is needed. A device that answers neither table keeps
  only its management address, and the README says so.
- **Not used.** Two other sources are not used:
  - the management addresses that LLDP or CDP neighbours report
    (`neighbor_entries.man_addresses`): they are one device's claims about
    another and are not stored as the remote device's own;
  - IP-to-MAC entries: they belong to other hosts.
- **Excluded from matching.** Loopback (127.0.0.0/8, ::1), link-local,
  unspecified and multicast addresses. Many devices hold them, for example
  127.0.0.1 on every Junos device. An agent that announces one is
  `unknown_agent`.
- **One address on several devices.** Address rows are never deleted: they
  keep their last-seen time, so an address that moved can remain on its old
  device. For each address, the latest observation on each device is
  compared by discovery run:
  - if two devices saw it in the same run, as with duplicated private
    addresses in separate routing instances, it is `ambiguous_agent`;
  - otherwise it belongs to the device that saw it in the most recent run.
- **Scope.** The scope is checked on the device, not on the agent address: a
  device is in scope when at least one of its `management` addresses is
  inside the current allowed ranges and outside the exclusions. A loopback
  used as agent address can then sit outside the scanned ranges, as it
  often does. If the device has no management address left in scope, the
  datagram is `out_of_scope`.
- **Refresh.** The map of agent addresses is read at start and every 60
  seconds. It joins `device_addresses` with the run of each address's last
  query, plus the current discovery settings, and is kept in memory as a
  dictionary. A device that leaves the inventory or the scope stops being
  accepted within 60 seconds.
- **Hypothesis S4.** The agent of a real device announces an address that
  is among those stored for it: its management address or one from its
  address table. If not, for example when the agent address is configured
  on an interface the device does not report, its datagrams are dropped as
  `unknown_agent` and counted. The receiver status on the page and in the
  API shows that count, so the problem is visible, not silent. The
  replay of a real capture (D13) checks S4.

**What is kept from a drop.** A counter per reason, and for `other_protocol`
per protocol and version, per interval; nothing else: no address, no byte.
Warnings about drops are logged at most once per minute per reason, with
counts only.

### D4. Decoder — Decision
It reads sFlow v5 as specified by sFlow.org, big-endian XDR:
- **Datagram header.** Version, agent address type and address (IPv4 or
  IPv6), sub-agent id, sequence number, uptime and number of samples.
- **Samples.**
  - **Flow sample** (enterprise 0, format 1) and **expanded flow sample**
    (format 3): sequence, source id, sampling rate, sample pool, drops,
    input and output interfaces (format 1 packs the "discarded" and
    "multiple" encodings into the high bits; format 3 has explicit fields),
    and flow records.
  - **Counter sample** (format 2) and **expanded counter sample** (format 4):
    the generic interface counters record (enterprise 0, format 1):
    `ifIndex`, `ifType`, `ifSpeed`, direction, status, 64-bit in and out
    octets, and the 32-bit packet, error and discard counters.
- **Flow record "raw packet header"** (format 1): header protocol (only 1,
  Ethernet, is parsed further), frame length, stripped bytes and the header
  bytes. Inside it:
  - Ethernet II, with up to two 802.1Q or 802.1ad tags;
  - IPv4, using its IHL, never 20 assumed;
  - IPv6, with up to 4 extension headers, then the first upper layer header;
  - TCP, UDP and ICMP/ICMPv6, for ports and type.
- **Anything else** is skipped by its declared length and counted as
  `unknown_sample`, `unknown_record` or `unparsed_header`: other
  enterprises and formats, other header protocols, other EtherTypes, IP
  fragments after the first.
- **Rules.**
  - Every declared length is checked against the remaining bytes, and a
    record must end on its declared boundary. Any violation makes the whole
    datagram `malformed`, so nothing partial is aggregated.
  - The number of samples and records is bounded by the bytes left: a count
    that cannot fit is `malformed` before any loop.
  - The decoder returns plain dataclasses, or a reason. It raises nothing
    that the receiver does not catch.

The frame length of a sample is the original frame length that the agent
reports, not the captured header length. Estimates use it (D5).

### D5. Estimates (RF-25) — Decision
For a set S of flow samples (a key, an interface, an interval):
- `bytes = Σ frame_length × sampling_rate`;
- `frames = Σ sampling_rate`;

each sample scaled by **its own** sampling rate. This is the standard sFlow
estimator ("Packet Sampling Basics", sFlow.org). No configured or assumed
rate is ever used.

The estimate is inferred, with the method `sflow-sample-scaling` v1. Its
evidence holds:
- `samples` (|S|), and the minimum and maximum sampling rate;
- the drops reported;
- the relative error at 95 % confidence of the bytes,
  `1.96 × sqrt(V) / bytes`, with `V = Σ N_i (N_i − 1) L_i²` over the
  samples (N_i the sampling rate, L_i the frame length): the unbiased
  variance estimate of a sum sampled with probability 1/N_i. With one rate
  and frames of similar size it reduces to `1.96 × sqrt(1 / samples)`, the
  figure of the same document. V is stored with each interface aggregate,
  in double precision, so D17 can use it.

That error is shown on demand. Below 30 samples it is over 35 % even
with frames of one size, which is
why the deviation rule needs that minimum (D9). The flag `samples_dropped`
is set when agents report dropped samples.

Inbound traffic of an interface comes from samples whose input `ifIndex` is
that interface; outbound from samples whose output `ifIndex` is. The values
0, "discarded" and "multiple" count for the agent's total, but not for an
interface.

### D6. Storage and provenance — Decision (migration 0008)
| Table | One row per | Holds |
|---|---|---|
| `sflow_receptions` | agent device and interval | device id, agent address, last UDP source address seen (unreliable, D3), interval start and length, datagrams accepted, sequence gaps (missing datagrams, from the datagram sequence numbers), samples and records skipped per reason, first and last receive time, and whether the key bound was reached. It plays the role of query and run for sFlow data (data-provenance delta) |
| `traffic_interface_aggregates` | reception and `ifIndex` | interface id (nullable: not in the inventory), inbound and outbound estimated bytes and frames, their variance estimates V (D5), samples, minimum and maximum sampling rate, drops, origin `inferred`, method and evidence |
| `traffic_top_aggregates` | reception, dimension (`sender`, `receiver`, `protocol`) and key | estimated bytes and frames, samples, sampling rates; the key `other` holds the rest of the dimension |
| `sflow_counter_samples` | reception, interface and counter sample | received time, the agent's counter sequence number, the stored counters, origin `observed` |
| `sflow_drops` | interval, reason and, for `other_protocol`, protocol and version | count only, with no address or device |

- **Keys.** A sender or receiver key is an IP address, IPv4 or IPv6. A
  protocol key is `tcp/<lower port>`, `udp/<lower port>`, `icmp`,
  `icmpv6`, `ip/<number>`, or `ethertype/<hex>` for frames that are not IP.
  The lower of the two ports approximates the service port without a
  heuristic list, and the method's assumptions say so.
- **MAC addresses** of sampled frames and payload bytes are never stored.
- **Validation.** Every write goes through store functions that check that
  the reception exists and belongs to the device, as the observation store
  does for queries. The composite foreign key `(reception_id, device_id)`
  refuses a row without a reception of the same device, and deleting a
  reception deletes its rows.
- **Evidence.** The aggregates store origin and method as columns, checked
  by the database (`inferred`, `sflow-sample-scaling`). Their evidence
  (samples, rates, drops, variance and error) is built when reading from
  those stored columns, so it is never stored twice.

### D7. Counter samples — Decision
The generic interface counters of a counter sample are values read from the
device's own counters, the same IF-MIB counters that SNMP polling reads,
only pushed by the agent instead of polled. Under the data-provenance rule
"Observed data", a value read from a device is observed.

Rates come from two consecutive counter samples of the same interface and
agent, ordered by receive time, with the polling rules for 64-bit counters:
- `counter-delta`, observed, when the counter increases;
- the gap `counter_decrease` when it decreases.

A decrease cannot be told apart between a reset, a reboot and a wrap of a
counter narrower than declared, so no rate is guessed. The interval of the
rate is the difference between receive times. Network delay makes that
interval slightly uncertain, and the method's assumptions record it. The
counter sample's own sequence number detects lost samples (gap
`missing_samples`).

Counter samples are never mixed into the estimates of D5. The page shows
both side by side, so that a reader can compare an estimate with a
measurement.

### D8. Interval, top N and volume — Decision
- **Interval.** `NETSCANNER_SFLOW_INTERVAL` is 300 s by default (60 to
  3600), the same as the default polling interval, so that polling and sFlow
  rates line up. At 1-in-1000 sampling on a 1 Gbit/s link at 30 % load
  (about 25 000 frames/s), a 300 s interval gets about 7 500 samples per
  interface, which keeps the 95 % error near 2 %. At 60 s the same link
  gets 1 500 samples (5 %), and quieter links fall below the 30-sample
  minimum much more often. The lab uses 60 s to keep the tests short.
- **Top N.** `NETSCANNER_SFLOW_TOP_N` is 20 (5 to 100) per dimension and
  agent and interval, plus "other".
- **In memory.** At most 10 000 distinct keys per agent and interval
  (`key_limit` flag); more go to "other".
- **Volume** (an assumption: the 10-minute capture of D13 is too short to
  check it). With 20 agents, 24 interfaces each and the
  defaults:
  - interface aggregates: 20 × 24 × 288 intervals/day ≈ 138 000 rows/day;
  - top aggregates: 20 × 3 × 21 × 288 ≈ 363 000 rows/day;
  - counter samples (agents commonly send them every 20 to 30 s):
    20 × 24 × 12 per 5 min × 288 ≈ 1.7 million rows/day.

  To keep that bounded, the receiver stores at most one counter sample per
  interface and interval: the last one. That gives 138 000 rows/day, at the
  cost of rates averaged over the interval.
- **Total.** About 640 000 rows/day; with 7 days of retention, about 4.5
  million rows, roughly 0.6 GB with indexes. That is acceptable for the
  single-server deployment and is checked with the stack test's sizes.
- **Retention.** `NETSCANNER_SFLOW_RETENTION`, 7 days (1 to 90), deleted
  hourly in batches by the `sflow` service, as polling does.

### D9. Deviations (RF-27) — Decision
Computed when reading, from the stored top and interface aggregates, never
stored and never sent anywhere. For a key k of a dimension on an agent, in
interval t:
- the baseline B is the up to `BASELINE_INTERVALS` (12) previous intervals in
  which k appears, looking back at most 4 × `BASELINE_INTERVALS` intervals
  (so a reading never scans the whole retention);
- a deviation is reported when bytes(t) > `DEVIATION_FACTOR` (3) × mean(B),
  with samples(t) ≥ `MIN_SAMPLES` (30) and |B| ≥ `MIN_BASELINE` (6).

It is inferred, with the method `sflow-mean-deviation` v1, and its evidence
holds the factor, the mean, the intervals of B, and the samples of t and of
B. A key over the factor without enough samples or baseline is listed
apart as insufficient (`insufficient_samples`, `short_baseline`), so the
reading says the data was insufficient; a key with no baseline at all raises
nothing. Interfaces are keys too (`<ifIndex>/in`, `<ifIndex>/out`); `other`
never is.

**Why this rule.**
- It is the one RF-27 names, a threshold on the mean.
- A reader can redo it by hand.
- It needs no training period beyond the baseline.
- With the minimum samples it does not fire on thin data.

**Limitations, stated in the API and the page.**
- A key that appears for the first time, or falls back from "other", has no
  baseline and raises nothing.
- Daily cycles are not modelled.
- A key below the top N in earlier intervals has no baseline either.

**Hypotheses S1 and S2.** Factor 3, a baseline of 12 intervals (1 hour at
300 s), at least 6 of them, and 30 samples are hypotheses.
- S1: they find real spikes without flooding the list.
- S2: 30 samples are enough at the sampling rates in use.

They are settings (`NETSCANNER_SFLOW_DEVIATION_FACTOR` 1.5 to 100,
`BASELINE_INTERVALS` 3 to 288, `MIN_BASELINE` 2 to `BASELINE_INTERVALS`,
`MIN_SAMPLES` 10 to 10 000). The lab checks only that the rule computes what
it says (D13).

### D10. API and page — Decision
- **Routes** under `/api/traffic` (spec): read-only, behind the session,
  with ranges checked like the polling series (time zone required, no
  longer than the retention).
- **Interface usage per interval.** The response gives the estimated bits
  per second as `bytes × 8 / interval`, and the counter-sample rate beside
  it.
- **Page** `/traffic`:
  - a range selector (last hour, 6 h, 24 h, custom);
  - an interface usage table per device;
  - a uPlot chart of one interface (estimated in and out, counter in and
    out), with a table alternative;
  - top tables with proportional bars drawn with CSS;
  - a deviations list;
  - the receiver status.
- **Marks.** Every estimate carries the "estimated" badge, and its samples,
  rates and error are shown on demand.
- **Chart library: uPlot 1.6.32**, pinned exactly. Published on 2025-03-14,
  more than two weeks ago (npm registry). MIT licence. No runtime
  dependencies. It ships `dist/uPlot.d.ts`, so no types package is added. It
  draws time series on a canvas, about 50 KB minified. Loaded dynamically by
  this page only, in its own chunk.
- **Alternatives:**
  - Chart.js: the latest 4.6.2 is under two weeks old, 4.6.1 was eligible;
    it depends on `@kurkle/color` and is larger;
  - Recharts: depends on Redux Toolkit, immer, d3 parts and more, so a far
    larger dependency tree;
  - hand-made SVG: possible for one series, but brushing and many points
    would be reimplemented.

  Rankings need no chart library: HTML tables with CSS bars are accessible
  by default.

### D11. Lab generator — Decision
- **Code.** `lab/sflow/generate.py`, standard library only. It builds
  datagrams from a deterministic pattern. The same module is imported by the
  tests, so the tests know every expected number exactly.
- **Image.** `lab/sflow/Dockerfile`: a pinned slim Python base, non-root,
  read-only file system.
- **Service.** `lab-sflow` in `docker-compose.lab.yml`, with
  `network_mode: "service:lab-sw-01"`. It shares `lab-sw-01`'s network
  namespace, so its datagrams leave from 10.99.0.2 without spoofing.
- **Target.** The `sflow` service joins `netscanner-lab`, like the
  collector. The generator targets it by name, and the internal lab network
  is never published.
- **Pattern, per interval of `SFLOW_GEN_INTERVAL` (60 s in the lab):**
  - **Senders and receivers.** Three senders in 192.0.2.0/24 and three
    receivers in 198.51.100.0/24, with fixed frame counts and lengths.
  - **Protocols.** `tcp/443`, `udp/53` and `icmp`.
  - **Interfaces.** Inbound on `ifIndex` 524 (`ge-0/0/23`) and outbound on
    525 (`ge-0/0/24`).
  - **Sampling rates.** Alternating 1-in-256 and 1-in-1024 between
    consecutive samples, to exercise RF-25.
  - **Counter samples.** For 524 and 525 every 20 s, increasing with the
    sampled volume.
  - **Spike.** After `SFLOW_GEN_SPIKE_AFTER` regular intervals (13), one
    sender sends 10 times its volume for one interval. The pattern then
    restarts.
- **Agent address and sequence numbers.** The agent address is 10.99.0.2,
  and sequence numbers increase. A test mode can drop datagrams on purpose,
  to show sequence gaps.
- **Data.** The manifest lists the generator as synthetic. MAC addresses of
  the sampled frames are locally administered (`02:00:00:aa:fN:..`), and
  every IP is a documentation address. No real capture is used.
- **The stack test** waits for two lab intervals after discovery, then
  checks the interface usage of `lab-sw-01`, that the top sender is the
  pattern's, and the receiver status. It does not wait for the spike (13
  minutes): the in-process tests check the spike with a controlled clock.

### D12. Tests — Decision
- **Other protocols (D14):** NetFlow v5, v9, IPFIX, sFlow 2 and 4, and
  unknown content, each counted with its label; the receiver and the census
  tool agree on every synthetic datagram.
- **Census and replay tools (D15, D16):** the cases listed there.
- **Coherence check (D17):** on stored fixtures, e and b computed by hand;
  rows left out per reason; the whole-capture row; output with neutral
  labels only.
- **Decoder:** the generator's valid datagrams (IPv4 and IPv6 agents, both
  flow sample formats, VLAN, IPv6 with an extension header, ICMP);
  truncated at every byte boundary of one datagram; inconsistent lengths;
  version 4; unknown sample, record and header types; sample counts that
  cannot fit; a fuzz loop of random mutations that must never raise.
- **Acceptance:** unknown agent; the same agent from a rewritten source
  (accepted, source recorded as unreliable); an agent address from the
  device's address table, not its management one; 127.0.0.1 and link-local
  agents; an address on two devices in one run (`ambiguous_agent`) and one
  that moved between runs; a device whose management address leaves the
  scope while its loopback agent stays outside the ranges;
  out of scope after a settings change; oversized; rate limited per agent
  and in total, with every agent arriving from one source address.
- **Aggregation:** exact estimates from the pattern; each sample's rate
  (RF-25); the top N and "other"; unknown `ifIndex`; counter-sample rates
  and `counter_decrease`; retention; DB unavailable and recovered.
- **Deviations:** the spike with a controlled clock; too few samples; no
  baseline; invalid settings.
- **API:** every route, 422 ranges, and 401 via the route enumeration test.
  **Web:** Vitest with uPlot mocked; the "estimated" mark; the table
  alternative; no data; both languages.
- **Deployment and stack test:** the published ports with the default, 2055
  and `6343-6344`, `sflow` stopping
  without affecting the others, and lab traffic through the web port.

### D13. Validation: synthetic sFlow, and one real capture replayed by the author — Decision (changed in the second review)
**Synthetic validation.** The generator proves four things:
- the decoder follows the sFlow v5 format as written;
- estimates use each sample's own rate;
- aggregates and deviations compute what they claim;
- the service survives bad input.

**Validation with a real capture, inside the TFE.** The author took about
10 minutes of real sFlow v5 with the capture tool on this workstation. The
capture is kept outside the repository. No AI tool reads it, lists it or
runs anything on it. The only code that opens it is the census tool (D15)
and the replay tool (D16), both run by the author, both printing counts
only. The procedure:
1. **Own stack.** Start a stack under its own Compose project name and web
   port, separate from any other. Set:
   - `NETSCANNER_SFLOW_BIND_ADDRESS=127.0.0.1`;
   - a free port in `NETSCANNER_SFLOW_PORTS`;
   - `NETSCANNER_SFLOW_INTERVAL=60`, which gives about 9 complete intervals
     in 10 minutes, instead of 2 at 300 s.

   Its database is new and is removed at the end.
2. **Inventory.** From that stack, the author runs a discovery of the
   network ranges of the devices that exported the capture. Without it,
   every datagram is `unknown_agent`, by design (D3).
3. **Census.** Run `scripts/flow_census.py` on the capture. Its counts show
   the protocols and versions on the port and the sample types.
4. **Replay.** Run `scripts/flow_replay.py` on the capture, towards
   `127.0.0.1` and the configured port, at the original speed. It prints
   counts only. Wait one interval after it ends, so the last interval is
   stored.
5. **Receiver status.** Read it on the page or at `/api/traffic/status`:
   datagrams accepted, and drops per reason, protocol and version. The
   `unknown_agent` and `ambiguous_agent` counts check S4.
6. **Coherence check.** Run the check of D17 in the own stack's `sflow`
   container. It prints relative errors and sample counts per numbered
   interface and interval, and a summary.
7. **Report.** Only those aggregated results go to the report: census
   counts, replay counts, the receiver counts and the coherence summary.
   No address, name, interface, port or time of the real network goes to
   the report or the repository.
8. **Clean-up.** `docker compose -p <project> down -v` removes the stack and
   its database, which held the inventory and the aggregates of the real
   network.

**Still not proven.**
- Other vendors or firmware than those in the capture.
- Long-term behaviour.
- The usefulness of the deviation parameters (S1, S2): 10 minutes give no
  baseline of 6 intervals with a known spike.

The report states these limits.

### D14. Other flow protocols on the same port — Decision (added in review)
Devices may be configured to export NetFlow or IPFIX to the same port by
mistake, and a real capture may show it. The receiver recognises them by
their first bytes, counts them, and drops them as `other_protocol` with a
protocol and version. It never decodes or stores them further.

| Label | Recognised by |
|---|---|
| `sflow/5` | first 32-bit word 5, then agent address type 1 (IPv4) or 2 (IPv6) |
| `sflow/2`, `sflow/4` | first 32-bit word 2 or 4, then address type 1 or 2 |
| `netflow/5` | first 16-bit word 5, a count of 1 to 30 records, and a datagram length of exactly 24 + 48 × count |
| `netflow/9` | first 16-bit word 9, a 20-byte header, and a first flowset id of 0 (template), 1 (options template) or 256 and above (data), never the reserved 2 to 255 |
| `ipfix/10` | first 16-bit word 10, a message length field equal to the datagram length, and a first set id of 2 (template), 3 (options template) or 256 and above (data) |
| `unknown` | anything else, such as the `NETSCANNER-TEST` text of the capture tool |

The checks never overlap: sFlow starts with a 32-bit version, so its first
16 bits are 0, while NetFlow and IPFIX carry their version in the first 16
bits. The same classification code is copied into the census tool (D15).
That tool has no dependencies by design, so it cannot import it. A test runs
both on the same synthetic datagrams and checks that they agree.

### D15. Flow census tool — Decision (added in review)
`scripts/flow_census.py`, standard library only, imports nothing from
NetScanner, opens no socket. It reads captures with the pcap reader it
shares with the replay tool (D16).
- **Input.** Classic pcap files (both byte orders; microsecond and
  nanosecond magic), with link types Ethernet (1), raw IPv4 and IPv6 (101,
  228, 229), Linux cooked v1 (113) and v2 (276). The capture tool writes
  Linux cooked v2, because tcpdump runs with `-i any`.
- **Output.** Counts only:
  - packets and UDP datagrams;
  - non-UDP packets, IP fragments and truncated records;
  - datagrams per protocol and version (D14);
  - for `sflow/5`: flow, expanded flow, counter and expanded counter
    samples, samples of other types, and malformed datagrams.
- **Never shown, stored or sent.** No address, port, agent, interface
  number, timestamp or payload byte. The output format is fixed text that a
  test checks against a list of allowed labels and numbers, so that a later
  edit cannot add a field by accident.
- **Exit codes.** 0 on success, also with truncated records or malformed
  datagrams, which are counted; 2 for pcapng, unknown formats or unreadable
  files, with a message that holds no content of the file.
- **Purpose.** It lets the author check a real capture (D13), kept outside
  the repository, without anyone reading its content: the counts say whether
  the devices send sFlow v5, which samples they use, and whether other
  protocols reach the port. Those counts can go into the report.
- **Tests.** Synthetic pcaps written by the lab generator's code, in a
  temporary folder:
  - each link type, both byte orders and both timestamp resolutions;
  - every protocol of D14;
  - an sFlow v5 datagram truncated inside a sample;
  - a truncated pcap record, a fragmented datagram, a non-UDP packet;
  - pcapng and a non-capture file;
  - a check that no address, port or payload of the synthetic datagrams
    appears in the output.

### D16. Flow replay tool — Decision (added in the second review)
`scripts/flow_replay.py` uses only the standard library and imports
nothing from NetScanner. It shares the pcap reader with the census
(`scripts/flow_pcap.py`, standard library only), so both read captures the
same way.
- **Input.** One or more classic pcap files, as in D15. Files are ordered
  by the timestamp of their first record, since the capture tool writes a
  ring of files. pcapng and unknown formats exit with code 2.
- **Target.** `--target` takes an address and port. Only loopback
  addresses (127.0.0.0/8, ::1) are accepted; any other exits with code 2
  before reading any file. Replaying sends the capture's content, and on
  loopback it never leaves the machine. Docker Desktop and Docker Engine
  both deliver a host loopback datagram to a port published on 127.0.0.1.
- **What is sent.** For each complete UDP datagram, its payload,
  unchanged, from an ephemeral port of the tool's own socket. The original
  addresses and ports are not reproduced, and they need not be: acceptance
  uses the agent address inside the payload (D3).
- **Skipped and counted.** Non-UDP packets, IP fragments (only complete
  datagrams are sent) and truncated records.
- **Timing.** Datagram i is sent at `start + (t_i - t_0) / speed` on the
  monotonic clock, scheduled from the start, so delays do not add up. The
  intervals between datagrams are the original ones.
  - A timestamp earlier than the previous one is sent at once and counted
    as `out_of_order`.
  - `--speed` is 1 by default and accepts up to 1000, for tests only. With
    any other value the tool prints that the timing is not the original
    one and that the results are not for the coherence check or the
    report.
- **Output.** Counts only: files, datagrams sent, skipped per reason,
  out-of-order timestamps, send errors, and the original and elapsed
  durations in whole seconds. No address, port, timestamp or payload byte.
  The same fixed-format test as the census checks it.
- **Exit codes.**
  - 0 when every datagram was sent;
  - 1 when any send failed. Send errors are counted and the replay goes
    on: on loopback with nothing listening, the system reports
    "connection refused";
  - 2 for a refused target or an unsupported file.
- **Tests.** Synthetic pcaps from the lab generator and a UDP socket of the
  test on 127.0.0.1:
  - payloads byte-identical and in order;
  - send times computed with an injected clock and sleep, at speed 1 and 10;
  - a timestamp going backwards;
  - two files in reverse name order;
  - a non-loopback target refused before any read;
  - pcapng;
  - non-UDP, fragment and truncated records counted;
  - nothing identifying in the output.

### D17. Coherence of estimates with counter samples — Decision (added in the second review)
A command run by the author after a replay, `python -m
netscanner.sflow.coherence`, in the `sflow` container of their own stack.
It is read-only on the database and has a range option, all stored data by
default. It compares the two independent measures the agents push.
- **Per device, interface, direction and interval t.**
  - Ê: the estimated bytes of D5 for interval t.
  - Ĉ: the increase of the matching counter (`ifInOctets` for inbound,
    `ifOutOctets` for outbound). It is taken between the stored counter
    samples of t−1 and t: the last one of each interval (D8). It is scaled
    to the interval: `Ĉ = Δcounter × T / (τ_t − τ_{t−1})`, with τ the
    receive times.
  - The relative error is `e = (Ê − Ĉ) / Ĉ`.
  - Rows are left out of the comparison, and counted, when:
    - either counter sample is missing;
    - the counter decreased (`counter_decrease`);
    - Ĉ is 0;
    - the interface had fewer than `NETSCANNER_SFLOW_MIN_SAMPLES` flow
      samples. Those rows are still printed, with their sample count, and
      are not in the summary.
- **A whole-capture row per interface and direction.** ΣÊ over the
  complete intervals, against the counter increase from the first to the
  last stored counter sample. A misaligned window then affects only the
  two ends of the whole replay, not every interval.
- **Output.** Only numbers and neutral labels:
  - device 1, 2… and interface 1, 2…, numbered by internal order, a
    mapping that is never printed;
  - in or out, and interval 1, 2…;
  - samples, e, and the expected bound b below;
  - a summary per direction: rows compared, rows with |e| ≤ b, median e
    and median |e|.

  No name, address, `ifIndex`, speed, time or byte count. The output format
  is fixed and tested like the census's.

**Expected value of the random error.** Each sample stands for its
sampling rate N_i frames. For a sum of frame lengths L estimated from n
samples, an unbiased estimate of the variance of Ê is
`V = Σ N_i (N_i − 1) L_i²`, summed over the samples. The interface
aggregates store it (D5, D6), and the expected 95 % bound is
`b = 1.96 × sqrt(V) / Ê`.
- With one rate N and frames of similar size, `b ≈ 1.96 / sqrt(n)`, with
  `n ≈ F / N` for F frames in the interval.
- So, for the same traffic, b grows with the square root of the sampling
  rate. With a mix of small and large frames it is up to about 1.4 times
  larger, and V already accounts for that.

| Traffic in a 60 s interval | N = 256 | N = 1024 | N = 4096 |
|---|---|---|---|
| 10 000 frames/s (F = 600 000) | n ≈ 2 340, b ≈ 4 % | n ≈ 590, b ≈ 8 % | n ≈ 150, b ≈ 16 % |
| 1 000 frames/s (F = 60 000) | n ≈ 234, b ≈ 13 % | n ≈ 59, b ≈ 26 % | n ≈ 15, below the minimum |

If only random error is present, about 95 % of the rows with enough
samples fall within ±b, and the median of e is near 0.

**Systematic effects, larger than b when present:**
- **Window.** The counter window is shifted from the interval by up to the
  counter-sample period p (often 20 to 30 s). With steady traffic this does
  not matter. With changing traffic it adds up to about p/T of error to an
  interval, in either direction. The whole-capture row reduces it to p over
  the whole duration.
- **Framing.** The sampled frame length includes the 4-byte FCS. A counter
  that excludes it gives a positive bias of 4 / mean frame length: about
  0.3 % at 1500 bytes and 6 % at 64 bytes.
- **Direction.** If the agent samples only inbound traffic, the inbound
  estimate of an interface is complete. The outbound one is complete only
  when every interface that forwards to it samples too. Otherwise "out"
  shows a negative bias. The inbound result is the main one.
- **What the sampler does not see.** Traffic generated by the device itself
  is counted by `ifOutOctets` and never sampled, and so are frames
  discarded before the sampler. Both give a small negative bias.
- **Dropped samples.** When samples report drops, the estimate falls by
  about drops / (samples + drops). Those rows are marked, and the summary
  counts them.

**Interpretation.**
- If |e| ≤ b in about 95 % of the inbound rows and the median e is near
  0, the estimates and the counters agree within sampling error.
- If the median e is beyond b with the same sign in every interface, an
  effect above is systematic. Its size and sign say which one.
- Scattered large |e| with few samples is the sampling error, not a fault.

## Data model and security impact

- **Migration 0008** with the tables of D6. Two inferred methods in the
  registry (`sflow-sample-scaling`, `sflow-mean-deviation`) and the observed
  use of `counter-delta`, all documented in `docs/provenance.md`.
- **New settings** `NETSCANNER_SFLOW_*` (ports, bind address, interval, top N, retention,
  limits, deviation parameters), validated at start-up, in `.env.example`
  and in the Compose environment of `sflow`. The deviation parameters also
  go to `api`, which reads them.
- **Security.**
  - One new listening socket, UDP only, bound to loopback by default.
  - Acceptance by inventory and scope, before decoding beyond 8 bytes.
  - Bounded memory and rates.
  - No content of rejected datagrams kept or logged.
  - Aggregates are sensitive inventory data: behind the session, never
    logged.
  - The service sends nothing and needs no credential.

## Risks / Trade-offs

- [Any host that reaches the port can write a known device's agent
  address and inject traffic attributed to it] → acceptance limits
  accidental misuse, not attacks, as D3 says. sFlow has no authentication. Exposure stays on loopback unless the
  operator binds it to the network, and the README advises a firewall rule
  that allows only the devices' addresses.
- [Rows grow faster than estimated with more agents] → top N, one counter
  sample per interface and interval, retention, and the volume figures in
  D8. All are settings.
- [Estimates with few samples are noisy] → the error is shown and the
  deviation rule needs the minimum samples.
- [A device uses as agent address one the inventory does not hold for it
  (S4)] → dropped as `unknown_agent` and counted. The page shows the drops,
  so the operator can discover that address.
- [An address held by two devices] → `ambiguous_agent`, counted, never
  attributed to either.
- [The real capture or data derived from it leaks] → nothing of it is
  read by AI tools or stored in the repository; the tools print counts
  only, the replay sends to loopback only, and the own stack is removed
  with its database (D13).
- [The uPlot bundle] → loaded only by the traffic page.

## Open Questions

None. Both open decisions this iteration needed (sFlow parser, chart
library) are closed in `openspec/config.yaml` with this change.

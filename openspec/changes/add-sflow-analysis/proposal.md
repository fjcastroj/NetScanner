# Proposal

## Why

OE5 of the report asks for "a traffic analysis module based on sFlow v5
that shows the usage per interface and the main senders, receivers and
protocols, and identifies basic deviations". Its requirements are in the
project context and in no spec yet:
- **RF-23 [E]** an sFlow v5 receiver tolerant to malformed datagrams;
- **RF-24 [E]** samples mapped to their device and interface;
- **RF-25 [E]** traffic estimated with the sampling rate of *each* flow
  sample, not the configured one, and counter samples handled separately;
- **RF-26 [E]** interface usage and top senders, receivers and protocols;
- **RF-27 [E]** a deviation over a configurable threshold on the mean.

SNMP polling (RF-07) measures how much traffic crosses an interface, but not
who sends it or which protocol. sFlow gives both, at the cost of being an
estimate, so the project's provenance rules apply: every estimate is
inferred and carries what it rests on.

Scope decision of the author: the module is validated with synthetic sFlow
in the lab and with one real capture of about 10 minutes, taken on the
author's workstation and kept outside the repository. The author replays it
against a stack of their own and keeps only aggregated results. No AI tool
reads that capture, and none of its content enters the repository.

## What Changes

- **New `sflow` service**, separate from the SNMP collector. It listens on
  one or several UDP ports, set in `NETSCANNER_SFLOW_PORTS` (6343 by default;
  the evaluation network will use another, so no other port is fixed), at a
  configurable bind address. Those ports are the only ones, besides the web
  port, that the deployment may publish.
- **Acceptance.**
  - Only sFlow v5 datagrams whose **agent address** is one of the
    addresses the inventory holds for a device in the authorised scope are
    accepted: its management address or any address of its own IP address
    table, which discovery already stores. No new query is needed.
  - An address held by two devices is dropped as ambiguous. An agent
    address the inventory does not hold is dropped as `unknown_agent` and
    counted, so a real agent that announces an unexpected address is
    visible (hypothesis S4).
  - The UDP source address decides nothing. A capture test on this
    workstation showed that Docker Desktop rewrites it to its bridge gateway,
    so it is recorded only as an unreliable value.
  - The agent address authenticates nothing either: sFlow has no
    authentication. The design says so, and so will the README.
  - Everything else is dropped and counted by reason, without storing its
    content or addresses.
  - A size limit and rate limits in total and per agent keep a flood from
    affecting the rest.
- **Other flow protocols on the port.** NetFlow v5 and v9, IPFIX and other
  sFlow versions are recognised by their headers, counted per protocol and
  version, and dropped with their own reason.
- **Own sFlow v5 decoder** (closes the open "sflowtool or own parser"
  decision).
  - It reads the datagram header, flow samples and expanded flow samples
    with raw packet headers (Ethernet, 802.1Q VLAN, IPv4, IPv6, TCP, UDP,
    ICMP), and generic interface counter samples.
  - Anything unknown is counted and skipped. Nothing malformed stops the
    service.
- **Aggregates only.**
  - Per interval: estimated bytes and frames per agent and interface, and
    the top senders, receivers and protocols per agent, with the rest in an
    "other" bucket.
  - Raw headers are never stored.
  - The interval and the retention are configurable, as in polling.
- **Provenance.**
  - Every estimate from flow samples is **inferred**: method
    `sflow-sample-scaling`, the sampling rates used and the number of
    samples.
  - Interface counters from counter samples are **observed**, like the same
    counters read over SNMP. Rates are derived from them with the polling
    rules.
- **Deviations** (RF-27). A sender, receiver, protocol or interface whose
  estimated bytes in an interval exceed N times its recent mean, with
  minimum samples and a minimum baseline, so that thin data raises nothing.
  The rule is computed when reading; its parameters are settings with
  default values stated as hypotheses.
- **API** behind the session, covered by the route enumeration test:
  interface usage, top senders, receivers and protocols over a range, the
  deviations, and the receiver's acceptance counts.
- **Web.** A traffic analysis page in Spanish and English:
  - interface usage, with a chart over time;
  - rankings of the top senders, receivers and protocols;
  - the detected deviations;
  - the receiver status.

  Every estimated value is marked as estimated. The chart library decision
  is taken here: **uPlot 1.6.32** (MIT).
- **Flow census tool.** `scripts/flow_census.py` is standalone, with no
  dependencies and outside the service. It reads pcap files and prints only
  counts: datagrams per protocol and version, and for sFlow v5 the flow and
  counter samples. It never prints addresses, ports or content. Its tests use
  synthetic pcaps. It lets a real capture kept outside the repository be
  checked without anyone reading it.
- **Flow replay tool.** `scripts/flow_replay.py`, also standalone and with
  no dependencies, sends the UDP payloads of a pcap to a loopback address
  and port with their original timing (faster only for tests). It prints
  counts only, and its tests use synthetic pcaps.
- **Coherence check.** `python -m netscanner.sflow.coherence` compares, per
  interface and interval, the bytes estimated from flow samples with the
  increase of the counters in counter samples. It prints only the relative
  error, the number of samples and the expected bound, with interfaces and
  devices numbered instead of named. The design defines how the error is
  read and what the sampling rate leads to expect.
- **Lab.** A synthetic sFlow v5 generator in the Compose lab sends from
  `lab-sw-01`'s address with a known pattern that lets the tests check the
  aggregates and trigger one deviation. Decoder tests use valid, truncated
  and malformed datagrams, other versions and unknown sample types, and
  unknown agents are rejected.

## Requirements covered

- RF-23, RF-24, RF-25, RF-26, RF-27 [E]: new.
- RF-28, RF-29 [E] (extended): provenance for data that devices push, rather
  than data that is queried.
- RNF-04 [E] (extended): sFlow datagrams validated; malformed data never
  crashes a process.
- RNF-07 [E] (extended): the sFlow receiver is its own service.
- RNF-03 [E] (applied to received data): only agents inside the authorised
  scope are accepted.
- RNF-09 [E]: nothing is installed on devices. Configuring sFlow on them is
  the operator's task and out of scope.
- RNF-10 [E]: tests with synthetic data only. RNF-12 [D] (already
  implemented): every text in both translation files.

## Capabilities

### New Capabilities

- `sflow-receiver`: the service, its ports and bind address, the acceptance
  and rate rules, the recognition of other flow protocols, the drop reasons
  and counts, and the sFlow v5 decoder.
- `flow-capture-tools`: the standalone census and replay of flow
  datagrams in pcap files.
- `traffic-analysis`: the interval aggregates, their provenance, the
  counter-sample rates, retention, the deviation rule, and the coherence
  check of estimates with counters.

### Modified Capabilities

- `deployment`:
  - the `sflow` service, among the independent components;
  - the published ports: `web`, plus exactly the configured `sflow` UDP
    ports;
  - the stack test.
- `data-provenance`: RF-28, extended to data that a device pushes (sFlow),
  whose source is the reception record of its interval instead of an SNMP
  query.
- `inventory-api`: traffic routes.
- `web-ui`: traffic analysis page.
- `snmp-lab`: the synthetic sFlow generator.

## Out of Scope

- Decoding or analysing NetFlow, IPFIX and J-Flow. Their datagrams are only
  recognised, counted and dropped.
- Storing raw packet headers, flow records or per-flow data beyond the
  interval aggregates.
- Alerts by e-mail or any other channel. Deviations are shown in the API and
  the page only.
- Configuring sFlow on network devices, or checking their sFlow
  configuration over SNMP (SFLOW-MIB).
- Validation beyond the one real capture that the author replays: other
  vendors and firmware, long periods, and the deviation parameters on real
  traffic.
- Using the new chart library for the polling history (RF-09 [D]). It is
  possible later and not part of this change.

## Impact

- **Backend.**
  - New package `netscanner.sflow`: receiver, decoder, acceptance and
    aggregation, with the entry point `python -m netscanner.sflow`.
  - New reading module for the traffic views and deviations, and routes
    under `/api/traffic`.
  - Settings `NETSCANNER_SFLOW_*` in `.env.example`.
  - Migration `0008`, with the reception, aggregate, counter-sample and
    drop-count tables.
- **Compose.**
  - A new service `sflow`, built from the backend image, running as a
    non-root user and depending on `migrate`.
  - It publishes `${NETSCANNER_SFLOW_BIND_ADDRESS:-127.0.0.1}:${NETSCANNER_SFLOW_PORTS:-6343}:${NETSCANNER_SFLOW_PORTS:-6343}/udp`:
    one port or one contiguous range. Non-contiguous ports need an
    operator's override file, documented.
- **Deployment test.** The rule "only `web` publishes a port" becomes "only
  `web`, plus exactly the configured `sflow` UDP ports".
- **Scripts.** `scripts/flow_census.py`, `scripts/flow_replay.py` and
  their shared pcap reader `scripts/flow_pcap.py`, with tests in
  `scripts/tests/`.
- **Frontend.** `uplot` pinned at exactly `1.6.32`, loaded by the traffic
  page only; the traffic page and navigation entry; keys in `es.json` and
  `en.json`.
- **Lab.**
  - A generator image and service in `docker-compose.lab.yml` that shares
    `lab-sw-01`'s network namespace, and the `sflow` service on the lab
    network.
  - Manifest and README entries. The synthetic flows use documentation
    addresses only.
  - The stack test checks the aggregates and the deviation.
- **Security.**
  - A new listening socket, with the default bind on loopback. Accepted
    agents are only those in the inventory and the scope, and drops are
    counted without content.
  - Traffic aggregates (addresses and protocols) are sensitive inventory
    data: they are behind the session and never logged.

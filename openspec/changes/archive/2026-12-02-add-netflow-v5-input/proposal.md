## Why

OE5 and the OE6 evaluation need traffic analysis from the devices of the evaluation network, and its flow exporter sends NetFlow v5, not sFlow. Today the receiver recognises NetFlow v5 and drops it as `other_protocol` (`netflow/5`), so no traffic analysis can be evaluated there. This change decodes NetFlow v5 and feeds it to the same analysis as sFlow: aggregates, top N, deviations, API and page. sFlow results stay exactly as they are.

## What Changes

- **NetFlow v5 decoder.** It reads the 24-byte header and the 48-byte records. It is tolerant like the sFlow decoder: a truncated datagram, a `count` that does not match the length, or a malformed one is counted as `malformed` and never crashes the service. The classification of `netflow/5` changes so that it no longer needs the exact length. Instead, the decoder decides whether the datagram is malformed. The receiver and the census tool change together.
- **Common flow record model.** The current aggregation reads sFlow flow samples directly. An internal flow record model is extracted, and aggregation, deviations, API and web work on it. A flow record holds:
  - the exporter;
  - the input and output interface;
  - the sender, receiver, protocol and ports;
  - bytes and packets;
  - the sampling rate, if there is one;
  - its basis: packets sampled by the device, or a flow already counted by the device.

  sFlow gives the same stored values and API values as before. A baseline recorded from the current code before the refactor proves it, and so does the existing sFlow test suite with its expectations unchanged.
- **Exporter attribution.** NetFlow v5 has no agent address, and Docker Desktop rewrites the source address.
  - A new setting assigns each UDP port, or range of ports, to an inventoried device by one of its addresses.
  - Optionally, and off by default, the source address is used when it is a known address of exactly one in-scope device and is not a gateway of the container.
  - The attribution is inferred, with its method and evidence on the reception record.
  - Datagrams that cannot be attributed are dropped and counted as `unknown_exporter`.
  - sFlow on an assigned port is still attributed by its agent address. If the agent belongs to another device, the datagram is accepted for that device and the mismatch is counted and shown.
- **Sampling** comes from the header's `sampling_interval`: 2 bits of mode and 14 bits of interval.
  - Without sampling, bytes and packets are the device's own counts. The part of a flow that lies inside one interval is **observed**, with method `netflow-exporter-count`.
  - With sampling, the values are scaled by the interval and are **inferred**, with method `netflow-sample-scaling` and their 95 % error.
  - What a Juniper firewall really puts in that field is a hypothesis, with a way to check it.
- **Flow time.** A flow lasts from `first` to `last`, which are converted to wall time with `sys_uptime` and the receive time. `unix_secs` and `unix_nsecs` measure the exporter's clock offset. A flow that crosses interval boundaries is spread over those intervals in proportion to time. That spread is inferred, with method `netflow-uniform-apportioning`. Recent intervals that can still receive parts of active flows are marked provisional.
- **Interfaces.** The 16-bit `ifIndex` values are matched with the interfaces of the attributed device. A value of 0 is not attributed to any interface. Unknown values are kept by number, marked as not in the inventory, as with sFlow.
- **Losses.** `flow_sequence` reveals lost flows per exporter and engine. They are counted on the reception record, and the affected aggregates are flagged `flows_lost`.
- **Validation.** The coherence check gains a comparison of NetFlow bytes with the increase of the SNMP-polled octet counters of the same interface, per interval. It prints only relative errors, with devices and interfaces numbered.
  - Its interpretation accounts for what a firewall leaves out: traffic outside its flow table, its own traffic and denied packets.
  - It also accounts for the Layer 2 overhead that NetFlow does not count.
- **Lab.** A synthetic NetFlow v5 generator runs in Compose from `lab-srx-01`'s address. Its known pattern includes flows inside and across intervals, sampled and unsampled headers, a lost datagram and a spike. The census tool also counts NetFlow v5 records, sampling modes and lost flows, with no address or port. The replay tool is unchanged.
- **Web.** Every traffic value states whether it comes from sFlow or NetFlow and whether it is observed or estimated. The device attribution states its method. The receiver status shows port assignments and NetFlow drops and losses.
- **Ports.** A port in both `NETSCANNER_SFLOW_PORTS` and `NETSCANNER_NETFLOW_PORTS` is refused at start-up and by the deployment test, with an error that names both variables and the port. The README gains a migration note for operators whose NetFlow arrives today on an sFlow port.
- **Start-up log.** The configuration line no longer shows `sflow_bind_address`, which inside the container is always the default and not the address the ports are published on. `sflow` logs instead what it listens on inside the container and that host publishing is set by Compose, with no host address (design D16).
- **Storage.** Migration 0009:
  - generalises `sflow_receptions` to `flow_receptions` and `sflow_drops` to `flow_drops`, adding protocol, listen port, attribution and loss columns;
  - adds the traffic interval and the basis to the aggregates.

  Existing sFlow rows are migrated as protocol `sflow/5` and basis `sampled`, with the traffic interval equal to the reception interval. **BREAKING** for code and queries that use the old table names. API fields are only added, never removed.

## Requirement IDs

- **OE5, RF-23 [E]:** the receiver gains a second input protocol: NetFlow v5 decoding, tolerant to malformed datagrams.
- **RF-24 [E]:** records are mapped to device and interface through exporter attribution and 16-bit `ifIndex`.
- **RF-25 [E]:** estimates use each datagram's own sampling interval, and unsampled NetFlow counts are kept apart from estimates.
- **RF-26 [E]:** interface usage, top talkers and protocols come from both sources.
- **RF-27 [E]:** deviations come from both sources, each on its own series.
- **RF-28 [E], RF-29 [E]:** the reception record is the source of NetFlow data, and the inferred attribution, basis, method and origin are shown on every value.
- **RNF-03 [E]:** only inventoried in-scope devices are accepted.
- **RNF-04 [E]:** every datagram is validated, and intake stays bounded.
- **RNF-07 [E]:** the existing `sflow` service receives both protocols, and no new component is added.
- **RNF-10 [E]:** synthetic NetFlow is available in the lab.
- **OE6:** the change lets traffic be evaluated on the evaluation network's exporter.

The report's requirements name sFlow v5 only. This change extends them to NetFlow v5 because the evaluation network exports NetFlow v5, and without it OE5 cannot be evaluated on real devices. The report must record that extension; that note lives outside this repository.

## Out of scope

- NetFlow v9 and IPFIX, which need template handling. Design D15 describes them as the next step, and they keep being dropped as `other_protocol`.
- A configured sampling rate that overrides the header. If hypothesis NF1 fails, a follow-up change adds it as an inferred value.
- Storing NetFlow fields beyond those sFlow already stores: next hop, AS numbers, masks, TCP flags and ToS are never stored.
- Telling NAT-translated addresses apart in the top senders and receivers.
- Splitting a capture with several exporters in the replay tool.
- Verification on Fortinet devices.
- Alerts. Configuring the exporters.

## Capabilities

### New Capabilities
- `netflow-receiver`: NetFlow v5 intake in the receiver. It covers the ports and their exporter assignments, the decoder, exporter attribution by port or source address, sampling from the header, flow time and its apportioning to intervals, 16-bit interfaces, losses from `flow_sequence`, and its settings.

### Modified Capabilities
- `sflow-receiver`:
  - the service also listens on `NETSCANNER_NETFLOW_PORTS`;
  - `netflow/5` is no longer dropped as `other_protocol`, and its classification no longer needs the exact length;
  - new drop reason `unknown_exporter`, and drops record their listen port;
  - sFlow received on a port assigned to another device.
- `traffic-analysis`:
  - estimates and aggregates rest on the common flow record model, with source, basis and traffic interval;
  - deviations are per source;
  - the coherence check gains the NetFlow-against-SNMP comparison;
  - provisional intervals;
  - retention covers NetFlow.
- `data-provenance`: the reception record is also the source of NetFlow data. NetFlow device attribution is inferred, with its method and evidence. A value's origin depends on its basis: counted, sampled or apportioned.
- `inventory-api`: traffic endpoints return the source, basis, origin and attribution of every value. The status endpoint returns port assignments, `unknown_exporter` drops per port and lost flows.
- `web-ui`: the traffic page marks the source and whether each value is observed or estimated, shows the attribution method, provisional intervals and the NetFlow receiver status.
- `flow-capture-tools`: the census also counts NetFlow v5 records, malformed NetFlow datagrams, sampling modes and intervals, and lost flows, never addresses or ports.
- `snmp-lab`: a synthetic NetFlow v5 generator from `lab-srx-01`'s address.
- `deployment`:
  - Compose publishes the NetFlow ports on the same bind address;
  - a port with an exporter assignment must be published one to one;
  - the stack test covers NetFlow through port assignment and through source address.

## Impact

- **Backend.**
  - New: `netscanner/flows/` (common model and aggregation, moved from `sflow/aggregate.py`), `netscanner/netflow/` (decode, attribution, timing, sequence).
  - Changed: `sflow/acceptance.py`, `sflow/classify.py`, `sflow/service.py` (dispatch by protocol), `store/models.py`, `store/traffic.py`, `traffic/*`, `api/routes/traffic.py`, `core/config.py` (`NETSCANNER_NETFLOW_*`).
  - Migration `0009`.
  - The coherence module gains `--counters snmp`.
- **Frontend.** `TrafficPage.tsx`, API types and the es/en locales.
- **Scripts.** `flow_census.py` and its tests. `flow_replay.py` is unchanged.
- **Lab.** `lab/sflow/netflow.py`, which uses the same image as the sFlow generator; a `lab-netflow` service in `docker-compose.lab.yml`; the manifest.
- **Deployment.** A NetFlow ports entry in `docker-compose.yml`; `.env.example`; the deployment test; `scripts/stack_test.py`.
- **Docs.**
  - README: the NetFlow setup, port assignment, firewall and the source-address caveat.
  - `docs/architecture.md`, `docs/provenance.md`, `docs/vendors/README.md` (hypotheses NF1 to NF5), CHANGELOG.
- **Dependencies.** None new.

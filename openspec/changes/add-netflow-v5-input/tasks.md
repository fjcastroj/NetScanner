## 1. sFlow baseline and common flow record model

- [x] 1.1 Before any refactor, record the sFlow baseline from the current code (design D2). Feed the lab generator's intervals 0 to 14, a drop pattern and the decoder test datagrams through decoder, aggregator and store. Write to a test fixture the stored rows, the four traffic API responses and the coherence output. Add a test that compares against the fixture and names any added field explicitly. Commit it alone, passing on the unchanged code
- [x] 1.2 Add `netscanner/flows/model.py` with the flow record model, and move the aggregation to `netscanner/flows/aggregate.py`, working on flow records with bases `sampled` and `counted`, the variance term `rate·(rate−1)·bytes²/packets`, and one protocol key function for both sources. Convert sFlow flow samples to records in `sflow/`. Add unit tests for both bases. The baseline test of 1.1 and every existing sFlow test must pass with unchanged expectations
- [x] 1.3 Add the traffic interval and the basis to the in-memory aggregates: the key is reception, traffic interval and basis, and the key limit counts keys across the traffic intervals of a reception. For sFlow, the traffic interval is always the reception interval. Add tests; the baseline still passes

## 2. Storage and provenance

- [x] 2.1 Write migration 0009 (design, data model):
  - rename `sflow_receptions` → `flow_receptions` (`exporter_address`, `protocol`, `listen_port`, attribution method, origin and evidence, `flows`, `lost_flows`, `out_of_order`, `exporter_restarts`, `clock_offset_ms`, `assignment_mismatch`) and `sflow_drops` → `flow_drops` (`listen_port`, protocol label for every reason);
  - add `interval_start`, `basis` and `flows` to both aggregate tables, with checks on (basis, origin, method) and new unique keys;
  - migrate existing rows as `sflow/5`, `sflow-agent-address`, `sampled`;
  - downgrade refuses while NetFlow rows exist.

  Add migration tests for upgrade with sFlow data, downgrade, and the refused downgrade; update the older migration and schema tests
- [x] 2.2 Update `store/traffic.py`:
  - store an interval with rows for several traffic intervals;
  - reject a NetFlow reception without attribution evidence, and a row whose (basis, origin, method) is not allowed;
  - retention by reception interval, deleting late parts with their reception.

  Add tests for each rule
- [x] 2.3 Register the methods `netflow-sample-scaling`, `netflow-exporter-count` (observed), `netflow-uniform-apportioning`, `netflow-mean-deviation`, `netflow-port-assignment`, `netflow-source-address` and `sflow-agent-address`, with assumptions and descriptions. The counted method states that it relies on the header and on Layer 3 bytes. Document them in `docs/provenance.md`; the registry test covers them

## 3. NetFlow v5 decoder and classification

- [x] 3.1 Add `lab/sflow/netflow.py` with the datagram builder of the NetFlow pattern (design D13). It is needed by the decoder tests: valid datagrams, truncated, count not matching the length, count 0 and 31, trailing bytes, zero packets, short octets, `last < first`, and sequence gaps. Add tests of the builder
- [x] 3.2 Add `netscanner/netflow/decode.py` (design D3), standard library only, never raising, keeping no next hop, AS, mask, flags or ToS. Add tests with the builder's datagrams for every case of 3.1, plus property tests with random bytes and random truncations
- [x] 3.3 Change `netflow/5` classification to version 5 with at least 24 bytes, in `sflow/classify.py` and its copy in `scripts/flow_census.py`. Extend the agreement test with truncated, inconsistent and 0/31-count NetFlow v5 datagrams. The sFlow classification tests stay unchanged

## 4. Settings and exporter attribution

- [x] 4.1 Add the `NETSCANNER_NETFLOW_*` settings (design D1, D5, netflow-receiver spec), validated at start-up:
  - ports, no overlap with the sFlow ports;
  - assignments: ports listened, no duplicates, IP literals;
  - source attribution, untrusted sources, active timeout.

  Errors name the setting without echoing addresses. A port in both port settings is refused with an error that names both variables and the port (design D1). Add tests for every invalid case, the overlap of a single port, of a port inside a range and of two ranges, and the defaults. Update `.env.example` with lab and documentation values only
- [x] 4.4 Fix the start-up configuration log (design D16):
  - leave `sflow_bind_address` and `web_bind` out of the generic settings line;
  - `sflow` logs its own fixed line: the address inside the container, its sFlow and NetFlow ports, and that host publishing is set by Compose.

  Add tests: the line with default and custom ports, no `sflow_bind_address` in any service's log, and no host address logged
- [x] 4.2 Add `netscanner/netflow/attribution.py`:
  - port assignments resolved against the agent map (`resolved`, `unknown`, `ambiguous`, `out_of_scope`);
  - source attribution, which excludes the container's default gateways (parsed from a given `/proc/net/route` text) and the untrusted sources;
  - evidence built from the matched address row.

  Add tests for each state, a gateway that is also an inventoried address, a rewritten source and a refresh that changes the scope
- [x] 4.3 Extend `sflow/acceptance.py`:
  - dispatch by classification to the sFlow or NetFlow path;
  - `unknown_exporter` and `out_of_scope` for NetFlow;
  - the per-exporter rate limit;
  - sFlow on an assigned port counted as `assignment_mismatch` and never rescued when its agent is unknown.

  Add tests for each case, including a flood on an assigned port while other agents keep being accepted

## 5. Sampling, time, losses and the service

- [x] 5.1 Add NetFlow-to-record conversion with the sampling decision of design D6: N of 0 or 1 is `counted`; N ≥ 2 is `sampled`, with `sampling_mode_unknown` for modes 0 and 3. Add tests for each row of the D6 table and for a rate change between datagrams
- [x] 5.2 Add `netscanner/netflow/timing.py` (design D8):
  - wall times from the receive time and `sys_uptime`, with modular uptime;
  - the clock offset;
  - placement of whole flows as `counted`, apportioning across boundaries as `apportioned`, with exact integer totals;
  - `flow_time_invalid` and `flow_span_exceeded` with their placement.

  Add tests for every scenario of the netflow-receiver spec, including the uptime wrap and a property test that the parts always add up to the record
- [x] 5.3 Add `netscanner/netflow/sequence.py` (design D10): losses per device, port, engine type and id; out-of-order datagrams; restarts by sequence jump or uptime decrease; and the `flows_lost` flag. Add tests for each case and for several engines on one port
- [x] 5.4 Integrate the NetFlow path into `sflow/service.py`:
  - listen on both port settings, with each datagram's listen port passed through;
  - reception records per (device, protocol, exporter address, port, interval);
  - attribution refreshed with the agent map, and gateways read at start-up and on refresh;
  - drops per reason, protocol and port.

  Add service tests with the generator's datagrams over three intervals, a database outage and a late part stored under a newer reception

## 6. Reading, deviations and API

- [x] 6.1 Update `traffic/reading.py` and `traffic/estimates.py`:
  - values per source;
  - sums of parts across receptions per traffic interval;
  - origin `observed` only when every part is observed, with the observed share in the evidence;
  - provisional intervals from `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT`;
  - the attribution on every device entry;
  - the NetFlow status: assignments, mismatches, drops per port, lost flows, restarts, clock offset.

  Add tests for every scenario of the traffic-analysis and inventory-api deltas. The baseline of 1.1 passes
- [x] 6.2 Update `traffic/deviations.py`: series per source; the method per source; minimum samples only for sampled values (sampled packets for NetFlow); provisional intervals skipped. Add tests with the NetFlow generator's spike, provisional and final, and with a device that has both sources
- [x] 6.3 Update `api/routes/traffic.py` and its response models, adding fields only. Add API tests, including the comparison of every pre-existing field with the baseline. The route enumeration and authentication tests cover the routes unchanged

## 7. Coherence with SNMP polling

- [x] 7.1 Extend the coherence module with `--source netflow --counters snmp` (design D12):
  - integrate the polling rates over each interval, with coverage of at least 90 % and polling's wrap, restart and unreliable rules;
  - compute e, e₂ with 18 bytes per packet, and the bound for sampled values;
  - whole-range rows and summary;
  - left-out reasons.

  The output identifies devices, interfaces and intervals only by sequence numbers. Add pure tests for each reason and the numeric scenario of the spec, the fixed output format, nothing identifying in the output, and the unchanged output without options against the baseline
- [x] 7.2 Document in the module docstring and in README the interpretation on a firewall (design D12), the procedure with a real export (design D14), and hypotheses NF1 to NF5 with how each is checked. Add NF1 to NF5 as hypotheses in `docs/vendors/README.md`

## 8. Lab, census and Compose

- [x] 8.1 Complete `lab/sflow/netflow.py` as a sender with the pattern of design D13:
  - targets from the environment;
  - unsampled by default, or sampled;
  - withheld datagrams, spike, and a `pcap` command.

  Add tests: reproducibility, expected parts and losses per interval, documentation addresses only, and the confidentiality check on the file
- [x] 8.2 Add the `lab-netflow` service to `docker-compose.lab.yml`. It uses the same image, `network_mode: service:lab-srx-01`, and targets the NetFlow port 2055 (assigned to 10.99.0.13) and, with a probe stream, the sFlow port (unassigned, with source attribution on in the lab; design D13). Set the lab's `NETSCANNER_NETFLOW_*` values, and add the generator to the manifest as synthetic and to the lab README
- [x] 8.3 Extend `scripts/flow_census.py` with the NetFlow v5 lines of design D14: records, malformed, invalid records, lost flows, out-of-order, restarts, and at most 8 sampling mode and interval pairs. Add tests with synthetic pcaps of the NetFlow generator, including nothing identifying in the output, a fixed format, a truncated datagram and one withheld datagram. `flow_replay.py` stays unchanged, and its tests still pass
- [x] 8.4 Add the NetFlow ports entry to `docker-compose.yml` on `NETSCANNER_SFLOW_BIND_ADDRESS` and the settings in the Compose environment of `sflow` and `api`. Update the deployment test: both port settings, a port in both settings (named with both variables and the port), the one-to-one rule for assigned ports, the scenarios of the deployment delta, and the README override example

## 9. Web

- [x] 9.1 Update the API types and `TrafficPage.tsx`:
  - source and origin marks on every value, with the observed share of mixed values;
  - the attribution of each device;
  - provisional intervals in the chart and its table;
  - per-source views;
  - the NetFlow receiver status (assignments, mismatches, drops per port, lost flows, restarts, clock offset);
  - "no flow data" instead of "no sFlow data".

  All text goes in the es and en locales. Add Vitest tests for each scenario of the web-ui delta and the locale key test. uPlot stays loaded by this page only

## 10. Stack test, docs and final checks

- [ ] 10.1 Extend `scripts/stack_test.py` and its tests:
  - NetFlow usage of `srx-01`, with counted parts observed;
  - attribution by port on 2055 and by source on the sFlow port;
  - the generator's lost flows in the status;
  - published ports of both settings;
  - sFlow of `lab-sw-01` still present.

  Back up and restore the image tags around it
- [ ] 10.2 Update the README:
  - NetFlow setup with real devices: `.env` with `NETSCANNER_NETFLOW_PORTS` and `NETSCANNER_NETFLOW_EXPORTERS`, one port per exporter, a bind address that is the machine's network IP, the Windows firewall rule per exporter address and port, the source-address option and why it does not work behind Docker Desktop, and the recommended active timeout of 60 s;
  - a migration note: a port of `NETSCANNER_SFLOW_PORTS` that receives NetFlow moves to `NETSCANNER_NETFLOW_PORTS`, with `NETSCANNER_NETFLOW_EXPORTERS` added. Left in both settings, the services refuse to start; left only in the sFlow setting, NetFlow is dropped as `unknown_exporter`;
  - how to read the receiver status;
  - what the start-up log says about addresses (design D16);
  - the security note.

  Also update `docs/architecture.md`, a CHANGELOG entry that states the table rename, and `openspec/config.yaml` project context (NetFlow v5 decided; v9 and IPFIX the next step)
- [ ] 10.3 Run the full backend suite as in CI (non-root, new virtual environment and uv cache, `uv sync --locked`, the lab tools step), the scripts tests, the frontend (lint, tests, types, build) in Linux, the stack test with its own project and ports, the hooks, the confidentiality and header checks, and `npx @fission-ai/openspec@1.5.0 validate --all --strict`. Report each real exit code

# Proposal

## Why

NetScanner discovers devices and their interfaces, but it does not yet
monitor anything. RF-07 [E] requires polling interface counters with
correct handling of counter wraps and device restarts, which the previous
prototype got wrong. Basic monitoring is part of OE2 and of the approved
scope of the project.

Polling sends traffic to production devices at a fixed rate, for as long as
it is enabled, which discovery does not. For that reason this change polls
only the interfaces the administrator selects, and it bounds and records the
load of every cycle.

## What Changes

- The administrator marks interfaces for monitoring from the device detail.
  If nothing is marked, no polling traffic is sent.
- The collector runs a polling cycle every 5 minutes (configurable),
  alongside discovery. Each cycle is a collection run of kind `polling`
  with its own query records, under the same client limits as discovery.
- In each cycle, GET requests read for every selected interface:
  `sysUpTime`, the traffic counters (64-bit, or 32-bit when the device has
  no 64-bit counters), errors, discards, operational status and
  `ifCounterDiscontinuityTime`.
- Raw samples are stored with their query and with the interface speed
  that applied when they were taken. Rates are computed when the data is
  read. The rules make a restart, a counter reset, a 32-bit wrap, missing
  discontinuity information and the cases where several wraps cannot be
  ruled out visible, never hidden. A rate that depends on an assumption is
  returned as inferred. Traffic is given in bits per second, and errors and
  discards both per interval and per second.
- Samples older than the retention period (7 days by default) are deleted,
  together with their polling runs and queries. Discovery data is never
  deleted.
- API endpoints to select interfaces, list the monitored ones with their
  latest values, and read the rate series of one interface. The run list
  shows discovery runs by default.
- Web interface: a monitoring switch per interface in the device detail and
  a monitoring page with the latest rate, status and age of each monitored
  interface.
- Lab: the synthetic switches get counters that change over time, including
  a 32-bit counter that wraps. The scripted agent plays counter sequences
  for the tests.

## Requirements covered

- RF-07 [E] interface counter polling with wrap and restart handling.
- RNF-06 [E] (extended) polling load bounded per cycle and shared with
  discovery.
- RNF-03 [E] (extended) every cycle checks the current scope before any
  datagram.
- RF-28, RF-29 [E] (extended) samples and rates carry origin, method,
  sources and age.
- RNF-01, RNF-02, RNF-04, RNF-10 [E] apply unchanged to the new code.

## Capabilities

### New Capabilities

- `interface-polling`: interface selection, polling cycles, samples, rate
  computation, retention and load limits.

### Modified Capabilities

- `device-discovery`: polling cycles run alongside the single discovery run.
- `collection-records`: reached-device records are kept for discovery runs;
  a polling run records its devices in its summary.
- `inventory-api`: monitoring endpoints, and the run list filtered by kind.
- `web-ui`: monitoring switch and monitoring page.
- `snmp-lab`: counters that change over time.

## Out of Scope

- RF-09 [D] traffic history chart. The API returns the series, but the
  chart and the choice of chart library (an open decision in
  `openspec/config.yaml`) belong to a later change.
- Alerts and thresholds of any kind. RF-27 is about sFlow traffic, in
  iteration 4.
- RF-08 [D] rediscovery and RF-10 [O] scheduled discovery.
- Per-interface intervals, packet counters, 64-bit error counters (IF-MIB
  has none) and sFlow counter samples.
- Detecting that an `ifIndex` was renumbered after a restart. Rates after a
  restart are marked, and the mapping is checked again by the next
  discovery (design D9).

## Impact

- Migration `0006`: `monitored_interfaces`, `interface_samples`,
  `agent_restarts`, a unique constraint `(id, run_id)` on `snmp_queries`, and
  a partial unique index for at most one active polling run.
- New package `netscanner.polling`. The collector gets a second loop.
- The registry gets the polling query sets and the rate methods.
- New settings `NETSCANNER_MONITOR_*` in `.env.example`.
- API: new routes under `/api/monitoring` and `/api/interfaces`, all behind
  the session. The route enumeration test covers them.
- Lab: the generator and the snmpsim data of `lab-sw-01` and `lab-sw-02`,
  plus the manifest. `srx-01` is not modified.

# Design

## Context

Discovery stores devices and interfaces, records every query and leaves the
collector idle between runs. Polling is a different kind of load: it sends
datagrams to the same devices again and again, for as long as it is
enabled, and in the evaluation those devices will be production equipment.
This design therefore starts from the load and works back to the data.

Facts from the code that shape this design:

| Fact | Consequence |
|------|-------------|
| `collection_runs.kind` already allows `polling`, and the unique index of one active run covers only `discovery` and `rediscovery` | A polling cycle is a run of kind `polling` and can run while a discovery run is active (D2) |
| `claim_pending_run` takes a tuple of kinds, `("discovery",)` by default | The discovery loop does not change; the polling loop creates and claims its own cycle together (D2) |
| `BoundedClient` holds a lock per device and a semaphore of devices for every call | If both loops share one client, the rule of one request in flight per device holds across discovery and polling with no new code (D7) |
| `BoundedClient.get` sends one GET with retries done by the walker and reports the datagrams | Polling uses GET only, no walks (D3) |
| Presence and the latest complete query are computed per device and `mib_object` | Polling queries need their own `mib_object` names, or a counter GET would count as the latest `ifXTable` query (D4) |
| `NETSCANNER_COLLECTOR_POLL_INTERVAL` already exists and means "how often the collector looks for pending runs" | The new settings use the prefix `NETSCANNER_MONITOR_` to avoid a name that reads the same (D12) |
| `list_runs` returns every run | With 288 cycles a day the discovery screen would be buried, so the list is filtered by kind (D10) |
| `lab-sw-01` has `ifHCInOctets`/`ifHCOutOctets` and `lab-sw-02` has only 32-bit counters, all with fixed values | The lab needs counters that move, and the tests need exact sequences (D11) |

## Goals / Non-Goals

**Goals:** periodic counter polling of selected interfaces with bounded and
recorded load, raw samples with provenance, rates that never hide a restart,
a reset or a possible multiple wrap, and a small interface to select
interfaces and see their latest values.

**Non-Goals:** charts (RF-09), alerts, per-interface intervals, packet
counters, detecting `ifIndex` renumbering, sFlow counter samples.

## Decisions

### D1. Only selected interfaces are polled — Decision
Table `monitored_interfaces`, one row per **monitoring period** of an
interface: `id` (the selection id), `interface_id`, `device_id`,
`selected_at`, `ended_at` (`NULL` while the selection is active), and
`counter_width` (`NULL` until the first sample, then 64 or 32, see D3). It
has a composite foreign key to `interfaces (id, device_id)` and a partial
unique index that allows one active row per interface.
- Deselecting sets `ended_at`. Selecting again creates a new row with a new
  id, so each period is identified without deleting the history.
- Every sample stores its selection id (D5), and rates are never computed
  between samples of different selections (D8). A sample from Tuesday and the
  first one after the interface is selected again on Friday never form a
  pair.

The administrator selects and deselects interfaces through the API. The
number of active selections is limited by `NETSCANNER_MONITOR_MAX_INTERFACES`
(100 by default, between 1 and 1000), and selecting one more is refused. With
no active selection no polling run is created, so the collector sends
nothing.

Alternatives: every interface of every discovered device (discarded: on an
Juniper firewall with 259 interfaces most of them are logical units or internal, and the
load would grow with discovery, not with a decision of the administrator);
every interface that is operationally up (discarded: the selection would
change by itself and the load could not be predicted).

The selection is configuration, not an observation, so it has no provenance
groups. Interfaces are never deleted, only marked stale, so a selection
cannot point to a missing row.

### D2. Polling cycles in the collector — Decision
The collector gets a second loop next to the discovery loop. Every
`NETSCANNER_MONITOR_INTERVAL` seconds (300 by default, between 60 and 3600),
counted from the start of the previous cycle, it:
1. reads the selection and, if it is empty, does nothing;
2. freezes the current parameters of D6, then creates and claims that
   `polling` run in a single transaction;
3. polls, stores, and closes the run with its summary.

A partial unique index allows at most one pending or running `polling` run.
If a cycle lasts longer than the interval, the next one does not start at
once. It starts at the later of two times: the previous start plus the
interval, or the previous end plus a fixed pause of 60 seconds. The summary
of the late cycle records `overrun: true` and `late_by_s`. After three
consecutive overruns the collector logs a warning, and `GET /api/monitoring`
reports the count, so a load the devices cannot follow is visible and never
turns into cycles back to back. At startup the collector marks both running
and pending polling runs as `interrupted`. A pending run may have frozen an
older scope, credential or selection, and RNF-03 requires each cycle to
copy the current scope. Pending discovery runs stay queued for execution.
Stopping the collector
cancels a cycle in progress without waiting for its requests: samples
already stored stay, the run stays `running`, and the next start marks it
interrupted before the polling loop starts again.

Alternatives: a separate `poller` service (discarded for now: it needs a
second SNMP client, so the per-device lock would no longer cover discovery
and polling together, and it adds a Compose service; RNF-07 is still met,
because polling is its own package and could move to its own process later);
cron-like fixed times such as :00 and :05 (discarded: every cycle would start
at the same moment as any other tool on the network, and it gains nothing).

### D3. What each cycle reads — Decision
GET requests only. Each GET carries `sysUpTime.0` and, for each interface
in the batch, eight objects:

| Purpose | 64-bit set (`NETSCANNER::ifCounters64`) | 32-bit set (`NETSCANNER::ifCounters32`) |
|---------|--------------------------|--------------------------|
| Traffic | `ifHCInOctets`, `ifHCOutOctets` | `ifInOctets`, `ifOutOctets` |
| Errors and discards | `ifInErrors`, `ifOutErrors`, `ifInDiscards`, `ifOutDiscards` | the same |
| Status | `ifOperStatus` | the same |
| Discontinuity | `ifCounterDiscontinuityTime` | the same (absent on devices without `ifXTable`) |

A batch holds up to `(NETSCANNER_MONITOR_MAX_VARBINDS − 1) / 8` interfaces
of one device. With the default of 33 varbinds that is 4 interfaces (a
Hypothesis, see HP3).

Choosing the set: `monitored_interfaces.counter_width` decides, not the
stored samples. With `NULL` the 64-bit set is tried first. If both 64-bit
octet counters answer `noSuchObject` or `noSuchInstance`, the same cycle asks
the 32-bit set for that interface. The width that answered is then saved in
the selection row, and later cycles use it from the start. Selecting an
interface again creates a new row with `NULL`, so 64-bit is tried again,
and the old samples are kept.

The cycle saves the width with one conditional update on the selection id
frozen in its parameters: `WHERE id = :selection AND ended_at IS NULL AND
counter_width IS NULL`. A selection created while the cycle was running has
another id, so it is never touched. A selection ended during the cycle keeps
the samples already taken, under its own id, but no width is written to
it. This is documented as a limitation: a
firmware upgrade that adds 64-bit counters is not picked up until the
interface is selected again.

`tooBig`: the batch is split in two and each half is sent again, down to a
single interface. Every request has its own query record. A single interface
that still gets `tooBig` ends as `error` with that category.

No response: when a batch gets no answer within the timeout and retries, the
other batches of that device are not sent in that cycle, so a silent device
costs one timed-out request per cycle, not one per batch. The interfaces of
both, the batch that did not answer and the batches skipped because of it,
are recorded under `no_response`, and the summary counts apart the batches
queried without an answer and the batches skipped. Neither stores a sample,
so neither produces a `not_available` sample.

Alternatives: walking `ifXTable` and `ifTable` (discarded: it reads every
interface to use a few, which is exactly the load D1 avoids); one GET per
interface (discarded: eight times more datagrams than needed with the
default batch).

### D4. Query records of polling — Decision
Each GET is one row in `snmp_queries`, with operation `get`, run kind
`polling`, and `mib_object` `NETSCANNER::ifCounters64` or
`NETSCANNER::ifCounters32`. These names say that the query is a set the
project defined, not a MIB table. They are added to the registry and are
not part of the inventory sources. Polling never writes to `interfaces` or to
any observation table of the inventory, so presence, staleness and the
latest complete query of the inventory are not affected.

Outcome of a GET: `ok` when the agent answered. Per-object exceptions go into
the sample (D5), not into the query outcome. `no_response`, and `error` with
category, use the client's rules. `row_count` is the number of samples
received in the answer to that GET, stored plus rejected, as in every other
query, and `rejected_count` the samples rejected by validation, so
`rejected_count <= row_count` holds as for discovery queries.

### D5. Samples — Decision
Table `interface_samples`: `id`, `run_id`, `query_id`, `device_id`,
`interface_id`, `selection_id`, `sampled_at` (when the response was received, UTC),
`sys_uptime` (hundredths of a second), `counter_width` (32 or 64),
`in_octets`, `out_octets` (`NUMERIC(20,0)`, because Counter64 does not fit in
a signed BIGINT), `in_errors`, `out_errors`, `in_discards`, `out_discards`
(BIGINT), `oper_status`, `discontinuity_time`, `speed_bps`, `if_type`,
`speed_query_id`, and `status` (`ok`, `partial`, `not_available`).

`speed_bps` and `if_type` are copied from the inventory when the cycle is
created, together with the query that last confirmed the speed
(`speed_query_id`), and no extra SNMP request is made. Rates are therefore
judged with the speed that applied when the sample was taken. A later
change of speed in the inventory does not rewrite the interpretation of old
samples.

- `not_available`: every counter of the interface answered `noSuchInstance`
  or `noSuchObject`, for example because the interface no longer exists. No
  rate is computed from it.
- `partial`: some objects are missing (for example `ifCounterDiscontinuityTime`).
  The missing ones are stored as `NULL`, and rates use only what is present.
- Foreign keys `(query_id, device_id)` to `snmp_queries (id, device_id)`,
  `(query_id, run_id)` to `snmp_queries (id, run_id)` (a new unique
  constraint on `snmp_queries`), `(interface_id, device_id)` to
  `interfaces`, and `(selection_id, interface_id)` to
  `monitored_interfaces (id, interface_id)`. This is the pattern the store already uses, so a sample
  cannot belong to a device or a run other than its query's.
- Values out of range (a negative counter, a Counter32 above 2^32 − 1,
  a status not defined by IF-MIB) reject that sample, and it counts in
  `rejected_count` (RNF-04).
- Index `(interface_id, sampled_at)`.

A sample is observed and is stored once, so it has a single time: its first
and last seen times are both `sampled_at`. Samples do not use provenance
groups, because they are never updated.

### D6. Scope, credential and target of a cycle — Decision
When it creates the run, the cycle copies into its parameters:
- the allowed and excluded ranges of the current discovery settings;
- the active credential's identifier (never the secret);
- the limits (D7);
- for each device, the target address: its management address, the latest
  address with source `management`;
- the selected interface ids.

It then builds a `ScopePolicy` from those parameters, as a discovery run
does. A device whose target address is out of scope or excluded is not
queried, and its interfaces are recorded in the summary as `out_of_scope` or
`excluded`. A device without a management address is recorded as
`no_management_address`. Without a usable credential the run fails with
`credential_unreadable` before any datagram.

Consequence: removing a range from the settings stops polling to that range
from the next cycle on, with no other action.

**Failures of one device.** As in discovery, an unexpected exception while
polling one device stops that device only: its interfaces not yet sampled
are recorded as `internal_error`, the summary keeps the device, the stage
(request, parse, record_query, store_samples or counter_width) and the
exception's class name, never its message, and the cycle continues with the
other devices. Every store call runs in its own transaction, so a failure
leaves no transaction open and does not stop the other devices from storing
their samples. The cycle fails only for database errors (`database_error`),
scope violations and an unusable credential (`credential_unreadable`).
Cancellation (the collector stopping) is not an error: it propagates, the
cycle does not continue, and the run stays `running` until the next start
marks it interrupted.

### D7. Load — Decision
- The collector creates one `BoundedClient` and gives it to both loops, so
  one request in flight per device and `NETSCANNER_SNMP_MAX_DEVICES` hold for
  discovery and polling together.
- Each cycle has a datagram budget, `NETSCANNER_MONITOR_MAX_DATAGRAMS` (2000
  by default), counted like discovery's (SNMPv3 engine discovery included).
  When the budget does not cover the next request, the remaining interfaces
  are recorded as `limit_reached` and the cycle ends as completed.
- Timeout and retries are the client's settings.

Load per cycle. Batches never mix devices, so the number of GET requests is
the sum over devices of `ceil(interfaces / 4)` with the default batch. The
budget counts sent datagrams. The responses double the traffic on the
network but are not counted in the budget.

| 100 interfaces spread over | GET requests | Sent, best case | Sent, base worst case (R = 1, every attempt times out, SNMPv3, no fallback or split) |
|----------------------------|--------------|-----------------|--------------------------------------|
| 1 device | 25 | 25 | 75 |
| 25 devices × 4 | 25 | 25 | 75 |
| 50 devices × 2 | 50 | 50 | 150 |
| 100 devices × 1 | 100 | 100 | 300 |

The best case has no retries, fallback or `tooBig`. The base worst case has
two attempts per request plus the SNMPv3 engine discovery of each call, but
still no fallback or split. A 32-bit fallback adds one request per affected
batch, and a `tooBig` split adds the halves, so the real figure can be
higher. The budget is therefore the effective limit, not the table. The 2000
default is a lab value. Before the first real poll, the budget is set to
about twice the base worst case of the actual selection,
computed with this table, and that figure is the one agreed with the network
administrators (HP6).

### D8. Rates computed when reading — Decision
Rates are not stored. The read computes them, in a pure function with its
own unit tests, from the samples of one selection (D1) in time order. Rates
are never computed between samples of different selections. For each pair,
`Δt` is the difference of `sampled_at` values.

**Series and gaps.** A sample with status `not_available` breaks the series:
the pair from the previous sample to it is a gap with reason
`interface_not_available`, no rate is computed between the samples before and
after it, and the next usable sample (`ok` or `partial`) starts a new
reference. A cycle that stored no sample for the interface (no response, an
error status, or not queried for lack of budget) does not break the series:
the next rate is computed over the real interval between the two samples
that exist, with all the rules below.

**What "observed" means for a rate.** A device never returns a rate. It
returns counters, and NetScanner computes the rate from two of them. The
data-provenance spec already classifies as observed a value derived by a
rule that a standard guarantees. IF-MIB defines counters as meaningful only
through their differences. A rate is therefore observed, with method
`counter-delta` or `counter32-single-wrap`, when the number of wraps between
the two samples is determined by the data. It is inferred when the number of
wraps has to be assumed. No third origin is added. The method tells a value
read directly apart from a value computed from what was read, and the
memoria explains this convention (section 5.3.2).

**Speed bound.** For octets, `bound = speed_bps × Δt / 8 × 1.1`, the most
octets the interface can carry in `Δt` with a 10 % margin for timing jitter.
The bound is valid only when:
- both samples have a speed;
- the interface type is `ethernetCsmacd` (6) or `ieee8023adLag` (161). For
  other types (VLAN, tunnel, loopback, vendor virtual types) IF-MIB defines
  `ifSpeed` as an estimate, and there it is not a limit (HP7).

If the speeds of the two samples differ, the larger one is used and the
point gets the flag `speed_changed`.

**Rules, in this order:**
0. **Interval.** If `Δt ≤ 0` there is no rate (`invalid_interval`). This
   cannot happen with times taken by one clock in order, but the function
   does not rely on it.
1. **Restart unknown.** If either sample lacks `sys_uptime`, there is no
   rate (`restart_unknown`).
2. **Agent restart.** If the new `sys_uptime` is lower than the previous one,
   or lower than `Δt` minus 5 seconds, there is no rate (`agent_restart`).
   The second condition catches a restart after which the uptime has already
   passed the old value: the uptime is then shorter than the time since the
   previous sample. `sysUpTime` measures the time since the management
   subsystem was reinitialised (RFC 3418), not necessarily since the device
   booted, which is why the reason says agent and not device. A decrease can
   also be the wrap of `sysUpTime` after about 497 days. It is treated the
   same way, which costs one interval.
3. **Counter discontinuity.** If both samples have `discontinuity_time` and it
   changed, there is no rate (`counter_discontinuity`). If either lacks it,
   the point gets the flag `discontinuity_unknown`. In that case a counter
   cleared without an agent restart cannot be detected. The flag does not
   change the origin, which is about wraps, but it is always shown.
4. **Width change.** If `counter_width` changed, there is no rate
   (`counter_width_changed`).
5. **Octets, 64-bit.** With `d = B − A`, a negative `d` is a reset
   (`counter_reset`, no rate). A 64-bit wrap would take decades even at
   100 Gbit/s. Otherwise the rate is observed (`counter-delta`). If the
   bound is valid and `d > bound`, the value is kept with the flags
   `above_speed` and `unreliable`. The count itself is determinate, but
   such a value points at an undetected discontinuity or a wrong speed.
6. **Octets, 32-bit.** Let `d₀ = (B − A) mod 2^32`, the smallest increment
   compatible with both values (no wrap if `B ≥ A`, one if `B < A`). The
   possible increments are `d₀`, `d₀ + 2^32`, `d₀ + 2 × 2^32` and so on, so
   with a valid bound the increment is unique exactly when
   `d₀ ≤ bound < d₀ + 2^32`:
   - if the bound is valid and `d₀ > bound`, no possible increment fits the
     speed. The rate is inferred (method `counter32-minimum-increment`) with
     the flags `unreliable` and `above_speed`;
   - if the bound is valid and `d₀ ≤ bound < d₀ + 2^32`, `d₀` is the only
     possible increment. The rate is observed, with method `counter-delta`
     when `B ≥ A` and `counter32-single-wrap` when `B < A`;
   - if the bound is valid and `bound ≥ d₀ + 2^32`, or the bound is not valid,
     more wraps cannot be ruled out. The rate is inferred
     (`counter32-minimum-increment`) with the flag `unreliable`.

   Inferred rates carry as evidence the speed, the interface type, `Δt` and
   both raw values. The method name says what is computed: the minimum
   increment compatible with the two values, which is not the same as
   assuming exactly one wrap.

   Example at 300 s: at 1 Gbit/s the bound is 4.1 × 10^10 octets, about
   9.6 times 2^32. Since `d₀ < 2^32`, `d₀ + 2^32` is always within the bound,
   so `lab-sw-02`'s rates are inferred and unreliable. At 100 Mbit/s the bound
   is 4.1 × 10^9, below 2^32 ≈ 4.29 × 10^9 (96 % of the counter), so
   `bound < d₀ + 2^32` always holds and any `d₀` within the bound is observed.
7. **Errors and discards.** These count packets, not octets, so the octet
   bound does not apply to them, and IF-MIB has only 32-bit versions. With no
   bound the number of wraps is never determined by the data, so, applying
   the general criterion, these values are always inferred:
   - a non-negative delta is returned as the minimum increment, inferred with
     method `counter32-minimum-increment` and evidence holding `Δt` and both
     raw values. It is not flagged `unreliable`: in practice a full wrap
     would need more than 2^32 events in one interval, and the memoria says
     so, but the classification does not pretend it is guaranteed;
   - a negative delta gives no value (`counter_decrease`), because a wrap and
     a reset cannot be told apart, and a reset is far more likely for these
     counters.

**Missing values.** If a counter is missing in either sample of a pair (a
`partial` sample), that counter has no value for the interval, with reason
`value_missing`; the other counters of the point are computed with their own
rules.

**Output.** Traffic in bits per second. Errors and discards both as the
increment in the interval and per second, as RF-07 in the memoria requires.
Each point carries both sample ids and both query ids as sources, its origin,
method, flags and, if inferred, evidence. This meets RF-28 without a stored
row.

Alternatives: storing rates when the sample arrives (discarded: it
duplicates state, and a change to these rules would leave old rates with
the old rules and no way to tell); `Δt` from `sysUpTime` (discarded for the
rate: the agent's clock is not the time the counters were read; it is still
used for rule 2); a third origin `derived` in the whole model (discarded: it
would change every existing table and spec, and the existing observed
derivation already covers it).

### D9. After an agent restart — Decision
After an agent restart, `ifIndex` values may have been renumbered, and
IF-MIB does not require them to stay the same. Two things are kept apart:
having complete interface data again, and having checked that each
selected `ifIndex` still is the same interface.
- When a cycle stores a sample and the restart rule of D8 holds against the
  device's previous sample, it records the restart in `agent_restarts`
  (`device_id`, `detected_at`, `run_id`, `query_id`). It also copies, for
  every interface of the device with an active selection, the `ifName` and
  `ifDescr` that the inventory held at that moment.
- When a discovery run closes, the collector checks the unverified restarts
  of the devices it reached. A restart can be checked only once the run has,
  after `detected_at`, a complete `IF-MIB::ifTable` query of the device, and a
  complete `IF-MIB::ifXTable` query too if the device has `ifXTable`. A
  completed run is not enough, because a run can complete with a partial
  walk. The check runs once the run is closed: a failure is logged with the
  class name of the exception only, leaves the restarts unverified, and
  never changes the status of the run.
- The check compares, for each copied interface, the `ifName` and `ifDescr`
  stored from those complete queries with the copy. The result per interface
  is stored in the restart record, with the queries used: `same` or
  `changed`. If an interface has no row with that `ifIndex` in a complete
  query, the result is `changed` too.
- Samples of an interface taken after the restart are flagged
  `mapping_not_verified` while the restart is unverified. Once checked, they
  lose the flag if the interface ended as `same`, and are flagged
  `mapping_changed` if it ended as `changed`. Rates from flagged samples carry the same flag plus
  `unreliable`. They are never presented as reliable values, because they
  may belong to another interface. Rates are never computed across the
  restart itself (rule 2 of D8).
- Matching `ifName` and `ifDescr` is evidence, not proof. Two interfaces could
  swap names and indexes at the same time. No reconciliation is attempted in
  this change: an interface that ends as `changed` keeps its flag, and the
  administrator can deselect it and select the right one.
- Retention never deletes an unverified restart. A verified restart is
  deleted when it is older than the retention period, like the samples. The
  flag therefore does not disappear because the sample that showed the
  restart was deleted.

Whether `ifIndex` is kept across restarts on the evaluation devices is HP2.

### D10. API — Decision
All routes are behind the session and listed in the route enumeration test.
- `PUT /api/interfaces/{id}/monitoring` with `{"monitored": true|false}`:
  `404` for an unknown interface, `422` with the reason `monitor_limit`
  above the ceiling. Selecting an already selected interface preserves the
  period and counter width. Deselecting an unselected interface changes
  nothing. Both return `200`. The ceiling check and change share a
  transaction serialized across requests. The CSRF header rule applies.
- `GET /api/monitoring`: the selected interfaces with their device, names,
  speed, counter width, time and age of the latest sample, status
  (`current`, `not_current` when the latest sample is older than three
  intervals, `no_sample`), latest rates with origin and flags or, when the
  latest pair of samples is a gap, `latest_rate_gap` with its reason (a rule
  of D8) and interval, and the outcome of the latest query of their device.
  Four situations are told apart without requesting a series: a rate, a gap
  with its reason, a `current` interface with one sample and so no pair yet
  (neither field), and the statuses `not_current` and `no_sample`; and, for the whole page, the
  number of consecutive overrun cycles (D2) and the ceiling of monitored
  interfaces (`max_interfaces`, from `NETSCANNER_MONITOR_MAX_INTERFACES`), so
  the interface can state the maximum when a selection is refused.
- `GET /api/interfaces/{id}/rates?from=…&to=…`: the rate points and the gaps
  of the range. A gap has its reason: a rule of D8, or the outcome of the
  device query from a cycle that selected the interface and stored no
  sample for it. Both bounds require a time zone. The range can be at most
  the retention period, and a point belongs to it by its final sample's
  timestamp, including the bounds. A page keeps the preceding sample as
  context across both the range and page boundaries. Points and gaps
  share the page order. `limit` is 500 by default and at most 2000.
  `next_cursor` is returned when more items exist. The cursor is signed
  and bound to the interface and range. An invalid cursor returns `422`.
- `GET /api/runs` returns discovery and rediscovery runs by default.
  `?kind=polling` lists cycles.

### D11. Lab — Decision
- `lab-sw-01`: the 64-bit octet counters of two interfaces use the snmpsim
  `numeric` variation module with a constant rate. In Compose a rate other
  than zero is then seen between two cycles.
- `lab-sw-02`: one 32-bit octet counter with a high rate, so it wraps
  within a few minutes and the `unreliable` flag is visible in Compose.
  With 200 Mbit/s on a 1 Gbit/s port and an interval of 38.2 s or more, the
  rate is always inferred and `unreliable`, without `above_speed` (the bound
  and its calculation are in `lab/README.md`).
- `lab-sw-01` also answers `ifCounterDiscontinuityTime` (0) on every
  interface, an invented object, so its rates carry no
  `discontinuity_unknown` flag.
- The `sysUpTime` of both synthetic switches grows at 100 hundredths per
  second from the value the generator gives it, so restarting a lab
  container is seen as an agent restart (`agent_restart`), not as a counter
  reset.
- `srx-01` is a real capture and is left as it is, so its counters do not
  change and its rates are zero. Changing a real capture would mix real and
  invented values.
- The generator produces the variation entries and the invented objects,
  and the manifest marks them as synthetic (`synthetic_variation`,
  `synthetic_objects`).
- Unit and integration tests do not use time-based variation. The scripted
  agent gets a sequence mode: each GET of an object returns the next value
  of a list, including the cases wrap, reset, uptime decrease, change of
  `ifCounterDiscontinuityTime`, `noSuchInstance` and `tooBig`.

snmpsim 1.2.2 includes the `numeric` variation module, with the options
`rate`, `initial`, `max` and `wrap`, for Counter32 and Counter64. This is
Confirmed by reading the module in the released package, and task 6.1
checks that it runs in the lab container. One detail: the module wraps
modulo `max` (2^32 − 1 by default), not modulo 2^32, so each simulated wrap
loses one octet compared with a real counter. This is negligible for a rate,
and it is written in `lab/README.md` so that nobody takes it as device
behaviour.

### D12. Settings — Decision

| Variable | Default | Range |
|----------|---------|-------|
| `NETSCANNER_MONITOR_INTERVAL` | 300 s | 60 to 3600 |
| `NETSCANNER_MONITOR_MAX_INTERFACES` | 100 | 1 to 1000 |
| `NETSCANNER_MONITOR_MAX_VARBINDS` | 33 | 9 to 60 |
| `NETSCANNER_MONITOR_MAX_DATAGRAMS` | 2000 | 1 to 50000 |
| `NETSCANNER_MONITOR_RETENTION` | P7D | P1D to P90D |

Out-of-range values stop the service and name the setting, as the existing
settings do. All of them go into `.env.example`, and the existing test
enforces it.

### D13. Retention — Decision
Once an hour the polling loop deletes, in batches and in this order, the
samples older than `NETSCANNER_MONITOR_RETENTION`, the verified agent
restarts older than the same limit (D9), then the queries and `polling` runs
that finished before it. A query still referenced by an unverified restart
is kept, with its run. Discovery runs, their
queries and every inventory table are never touched. Retention of samples is
not the staleness of RF-30, which still never deletes inventory data.

## Hypotheses to verify on real devices

| Id | Hypothesis | How to verify |
|----|------------|---------------|
| HP1 | The Juniper firewall, Juniper switches and Fortinet firewall of the evaluation network answer `ifHCInOctets`/`ifHCOutOctets` for physical interfaces and for the logical units that are selected. FortiSwitch is not available in the evaluation network and stays as future validation | First real cycle: the counter width of each sample and the queries with outcome per vendor |
| HP2 | `ifIndex` is kept across agent restarts on those models | When an `agent_restart` is seen, compare `ifName` and `ifDescr` from the next discovery with the previous ones. No device is restarted for the test |
| HP3 | 33 varbinds per GET never cause `tooBig` | Query records with category `error_status:tooBig` in the first real cycles |
| HP4 | `ifCounterDiscontinuityTime` is implemented (or answered as `noSuchObject`) | Sample status `partial` and its missing fields per vendor |
| HP5 | Counters are updated by the agent often enough that a 300 s interval gives a stable rate | Compare consecutive rates of a stable link over one hour |
| HP6 | The load of D7 is acceptable for production devices | Agreed with the network administrators before the first poll, with the base worst case of the actual selection, and checked afterwards with the datagrams recorded per cycle |
| HP7 | On the evaluation devices, `ifSpeed`/`ifHighSpeed` of `ethernetCsmacd` and `ieee8023adLag` interfaces is the real capacity (for a LAG, the sum of its active members) | Compare with the configuration that the network administrators provide for the selected interfaces; any mismatch leads to removing that type from the list of D8 |

## Risks / Trade-offs

| Risk | Mitigation |
|------|-----------|
| A long discovery run holds the device semaphore and delays cycles | `late_by_s` in the summary; the gap is visible in the series |
| Cycles that always last longer than the interval | Minimum pause of 60 s, warning after three overruns, count in the API (D2) |
| Speed used as a limit where it is only an estimate | Limit used only for Ethernet and LAG types (D8); HP7 |
| 32-bit counters on fast links give unreliable rates | Never hidden: inferred and flagged, with evidence (D8) |
| An `ifIndex` renumbered after a restart attributes traffic to another interface | `mapping_not_verified`, then `same` or `changed` after comparing names from complete interface queries; flagged rates are always `unreliable` (D9); HP2 |
| A counter cleared without an agent restart, on a device without `ifCounterDiscontinuityTime` | Not detectable; the flag `discontinuity_unknown` is always shown (D8) |
| A firmware upgrade adding 64-bit counters is not detected | Documented. Deselecting and selecting again retries 64-bit (D3) |
| Polling data is sensitive (traffic volume per interface) | Only behind the session, no export, logs carry only run ids and counts, never addresses or interface names |
| Polling runs fill the runs table | Retention (D13) and the run list filtered by kind (D10) |

## Security

- No new secret. The credential is resolved by the existing resolver for
  each device session, and the run parameters hold only its identifier.
- The scope is evaluated when the cycle is created, and again before every
  datagram by the adapter, as for discovery.
- Read-only: GET only, through the existing client.
- New routes behind the session, covered by the route enumeration test.
  `PUT` requires the CSRF header.
- A canary test covers a failing cycle: the canary community appears in no
  log, query record, sample or summary.

## Migration Plan

Migration `0006`, with upgrade and downgrade tests:
- table `monitored_interfaces`;
- unique constraint `(id, run_id)` on `snmp_queries`;
- table `interface_samples`;
- table `agent_restarts`;
- partial unique index `uq_collection_runs_one_active_polling`;
- the registry names and methods in code.

Downgrade drops the three tables, the constraint and the index. Polling runs already recorded
stay as historical runs.

## Open Questions

- Pending: the interval, the number of interfaces and the datagrams per
  cycle for the first real poll, to be agreed with the network
  administrators (HP6). The defaults are lab values.
- Pending: whether the monitoring page should show the last hour as a small
  table of points before RF-09 brings a chart. Not in this change unless the
  review asks for it.

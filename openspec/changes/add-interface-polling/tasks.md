# Tasks

Prerequisite: `add-admin-authentication` archived and merged (`main` at
`daaac3c` or later). Use only lab data. Do not read, list or search anything
under `local/` or outside the repository. Write files with LF line endings.
Stop after each numbered section and report, so the section can be reviewed
before the next one starts.

## 1. Data model and settings

- [x] 1.1 Migration `0006` per the Migration Plan (`monitored_interfaces` with selection id, `ended_at`, `counter_width` and one active row per interface, the `(id, run_id)` unique constraint on `snmp_queries`, `interface_samples` with the composite foreign keys and copied speed of design D5, `agent_restarts`, `uq_collection_runs_one_active_polling`), with upgrade and downgrade tests against PostgreSQL, including: a second active polling run refused while a discovery run can still be active, a sample whose device or run differs from its query's refused, a selection whose device differs from its interface's refused, a second active selection of one interface refused, a sample whose selection belongs to another interface refused
- [x] 1.2 Registry: query names `NETSCANNER::ifCounters64` and `NETSCANNER::ifCounters32`, methods `counter-delta`, `counter32-single-wrap` (observed) and `counter32-minimum-increment` (inferred), each with version and description; test that the inventory source lists do not include the polling names
- [x] 1.3 Settings of design D12 with validation and `.env.example` entries; tests: each default, each bound accepted, each value out of range refused naming the variable without echoing the value
- [x] 1.4 Check that `delete_unused_credentials` keeps a credential referenced by a pending or running polling run; test

## 2. Rate computation

- [x] 2.1 Pure function of design D8 in `netscanner.polling.rates`, without database or SNMP imports (architecture test); unit tests for every rule and scenario of the RF-07 rates requirement, including: no pair across two selections, `Δt` zero and negative, the order of the rules (a restart with a counter decrease reports `agent_restart`), the 5 s tolerance of the restart rule, the exact condition `d₀ ≤ bound < d₀ + 2^32` at both edges (an increment equal to the bound, a bound equal to `d₀ + 2^32`, and a bound above 2^32 that still gives a unique increment), the interface types that make the bound valid and one that does not (`l2vlan`), different speeds in the two samples, `discontinuity_unknown`, `restart_unknown`, errors and discards always inferred with their own rules (never the octet bound) and returned per interval and per second, and `above_speed` for 64-bit and 32-bit; this section is reviewed before section 3 starts
- [x] 2.2 Evidence of inferred rates within the evidence format and size limit of the store; test that the evidence of an octet rate holds speed, interface type, interval and both raw values and nothing else, and that of an error or discard counter holds the interval and both raw values

## 3. Polling cycle

- [x] 3.1 Scripted agent sequence mode per the snmp-lab delta, and `tooBig` per request; tests of the agent itself
- [x] 3.2 `netscanner.polling.cycle`: parameters of design D6 frozen at creation (with each interface's speed, type and speed query of design D5), scope policy from them, batching of design D3, 32-bit fallback in the same cycle and on later cycles of the same selection, width tried again after selecting again, the conditional width update (a selection ended or created during the cycle is never written), `tooBig` split, query records of design D4, samples of design D5 with validation and rejected counts, budget of design D7, summary; tests against the scripted agent for every scenario of the objects-read, scope and load requirements, with SNMPv2c and SNMPv3
- [x] 3.3 Polling never writes to inventory tables: test that after a cycle the interfaces' last seen times, presence and the latest complete `IF-MIB::ifXTable` query are those of the discovery run
- [x] 3.4 Canary test of the scope requirement: timeout, error status and malformed datagram with a canary community; the canary appears in no log record, parameter, summary, query or sample

## 4. Collector

- [x] 4.1 Polling loop of design D2 next to the discovery loop, both with the same `BoundedClient`; tests: no run while nothing is selected, interval counted from the previous start, 60 s minimum pause and `late_by_s` when a cycle overruns, warning and API count after three overruns, a polling cycle and a discovery run at the same time never having two requests in flight to one device (scripted agent `max_in_flight`), interrupted at restart, clean stop
- [x] 4.2 Restart records and the check of design D9, run when a discovery run closes; tests: restart then a discovery with complete `ifTable` and `ifXTable` and the same names (`same`, flags removed), a different `ifName` (`changed`, `mapping_changed` and `unreliable`), an `ifIndex` missing from the complete query (`changed`), a discovery that completes with a partial `ifXTable` walk (not checked), restart without discovery (`mapping_not_verified` and `unreliable`), a device without `ifXTable` checked with `ifTable` alone
- [x] 4.3 Retention of design D13 once an hour, in batches; tests: samples, verified restarts, polling runs and their queries older than the limit removed, an unverified restart and its query kept after its sample is removed, discovery runs, their queries and inventory untouched, default 7 days

## 5. API

- [x] 5.1 Routes of design D10 with input validation; tests for every scenario of the monitoring endpoints requirement, including 404, 422 `monitor_limit`, 422 range too long, pages and cursors returning every point once with a small `limit`, statuses `current`, `not_current` and `no_sample`, and the CSRF header on `PUT`. Includes the consecutive overrun count, idempotent selection, concurrent requests for the final slot, pairs across range and page boundaries, and rejection of invalid cursors and date-times without a time zone
- [x] 5.2 Run list filtered by kind; tests: default without polling runs, `?kind=polling`, unknown kind refused with 422
- [x] 5.3 Route enumeration test passes with the new routes and no change to its public list

## 6. Lab

- [ ] 6.1 Check that the snmpsim 1.2.2 `numeric` variation module runs in the lab container with a constant rate and with `wrap` on a Counter32; record in `lab/README.md` that it wraps modulo 2^32 − 1 (design D11)
- [ ] 6.2 Generator and data of `lab-sw-01` and `lab-sw-02` per design D11, manifest entries marking the variation as synthetic; tests: regeneration byte-identical, `srx-01` data unchanged

## 7. Web interface

- [ ] 7.1 Monitoring switch in the device detail and monitoring page per the web-ui delta, es and en, 30 s refresh; component tests: switch on and off, `monitor_limit` message, inferred and unreliable rate with method and reason on demand, `not_current` and `no_sample`

## 8. Deployment, documentation and checks

- [ ] 8.1 Stack test: after the lab discovery run, select two interfaces of `lab-sw-01` and one of `lab-sw-02` through the web port with a session, set `NETSCANNER_MONITOR_INTERVAL=60` in the lab override, wait for two cycles, and check that the monitoring list returns a rate above zero for `lab-sw-01` and an inferred `unreliable` rate for `lab-sw-02`
- [ ] 8.2 `docs/architecture.md` section on polling: the load table of design D7 and how to size the budget for a real selection, the rate rules and what each one guarantees, the convention for observed rates, the limitations of designs D3, D8 (cleared counters without discontinuity time, undetected full wrap of an error counter) and D9, and the hypotheses HP1 to HP7 with how each one will be verified; README entries for the new settings
- [ ] 8.3 `CHANGELOG.md` entry
- [ ] 8.4 `scripts/check_confidentiality.py --all`, the full suite on Linux after the last edit, the hooks, the stack test and `openspec validate --all --strict`; all green

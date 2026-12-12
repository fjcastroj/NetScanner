# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the
project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Visual refresh of the web interface (`refresh-ui-style`, RF-11, RF-14,
  RF-21), with no change of behaviour:
  - colour, spacing and type tokens for light and dark mode, following the
    system preference. A test checks WCAG 2.2 AA contrast for every pair the
    interface draws (88 pairs). There is one common focus ring, and
    forced-colours and reduced-motion rules;
  - a declared browser target (Chrome and Edge 111+, Firefox 114+, Safari
    16.4+), set as the build target. The stylesheet uses only CSS that is
    widely available on it;
  - project-owned inline SVG icons, and status marks (icon, word and colour)
    for the service status, run statuses and monitoring statuses;
  - an icon side navigation that collapses behind a "Menu" button on narrow
    screens. A summary bar shows the device count, the end-host count and
    the latest run. It refreshes on page change and every 60 s, not while the
    tab is hidden, and once when the tab is shown again;
  - topology map: cards with an icon and, for managed devices, the vendor
    with its origin. Links are taxi lines with the three line styles, and an
    inferred identity is marked with a hollow circle at the link's end. The
    map uses a stable `breadthfirst` layout (replacing `cose`) with
    expanded groups as containers, and has a "Rearrange map" button and a
    legend in words;
  - cards, forms, buttons and tables restyled on the tokens. Wide tables
    scroll in a named region that the keyboard can reach.

### Fixed

- Binary LLDP identifiers and text values (`fix-lldp-binary-identifiers`,
  RF-28, RNF-04):
  - LLDP chassis and port identifiers of subtype networkAddress are decoded
    as IPv4 or IPv6 addresses (hexadecimal when the family or length does
    not fit). MAC identifiers of the wrong length are kept as hexadecimal;
  - every octet string stored as text (LLDP, CDP, system group, interfaces,
    ENTITY-MIB) is stored as text only when it is valid, printable UTF-8.
    Otherwise it is stored as colon-separated hexadecimal, never with
    U+FFFD replacement characters. Trailing NUL padding is dropped;
  - an identifier with a zero octet no longer fails the whole discovery
    run (PostgreSQL refuses NUL in text);
  - a device whose chassis id was stored with replacement characters is
    matched by its address when it reports its chassis again, and its
    chassis id is replaced, instead of being split into two devices. Other
    values stored that way cannot be recovered, and are overwritten by the
    next discovery;
  - the neighbour view also matches a neighbour by a networkAddress chassis
    id that is a known address (`neighbor-chassis-address`, inferred), shown
    in the web interface in Spanish and English;
  - lab: `lab-ph-01` gets a networkAddress chassis id (IPv4 10.99.0.9); the
    stack test checks it.

### Added

- End-host location (`add-host-location`, RF-12 to RF-17, RF-22, RF-29, RF-30):
  - discovery reads `dot1dBasePortTable`, `ifStackTable`, `dot1qTpFdbTable`
    (or `dot1dTpFdbTable`) and `dot1qVlanFdbId`, bounded by
    `NETSCANNER_FDB_MAX_ROWS` (50000), with one forwarding-table attempt per
    device and run, so complete, partial, skipped and unanswered walks stay
    distinct;
  - logical units are translated to physical ports through `ifStackTable`,
    with aggregates and their members stored, and each failure recorded;
  - port roles (`host-port-role`) and locations (`direct`, `probable`,
    `not_located`), inferred and computed when reading, with reasons, flags
    and evidence; only sightings confirmed by a complete attempt classify;
  - `POST /api/hosts/search`, `POST /api/hosts/detail` and
    `GET /api/devices/{id}/hosts`, with the address in the body and 422
    answers that never echo it;
  - the *End hosts* page and the *Hosts per port* section of the device
    detail, in Spanish and English;
  - `NETSCANNER_HOST_RETENTION` (P30D, to be confirmed with the
    organisation) deletes end-host data and the end-host parts of
    evaluation snapshots, hourly and at the start of every discovery run;
    evaluation snapshots move to version 2 with host locations;
  - no host address in logs, URLs or browser storage in the cases tested;
    every engine hides statement parameters, internal errors are logged
    without their text, and PostgreSQL logs no statement, parameter or
    error DETAIL (`db` is recreated on the next `docker compose up`);
  - lab: hosts on access ports, two candidates, hosts only on an uplink
    behind a logical unit, an aggregate, a BRIDGE-MIB-only switch; the stack
    test checks host locations and scans the logs of `api`, `collector`,
    `web` and `db`.
- NetFlow v5 sequence diagnostic in `scripts/flow_census.py`
  (`add-netflow-sequence-census`, RF-23, RNF-04, hypotheses NF3 and NF6):
  - after the census's unchanged lines, a `netflow/5 sequence` section per
    file and per sequence flow (exporter, collector port, engine), with
    counts, sequence gaps and anomalies, ten explanation models (advance per
    record or per datagram; no separation, by source port, by sampling mode,
    by sampling interval, reconstructed chains labelled heuristic), and a
    conclusion with evidence and loss cause under experimental criteria
    printed at its start; `--detail` adds fit reasons and subsequences;
  - at most 1024 flows analysed and 32 detailed per file, anomalies first;
  - aggregate output only: numbers, closed codes and `name=number` fields;
    files named by position, flows and subsequences by order; addresses,
    ports, engine and sampling values exist only as in-memory keys, and
    payload and partition digests are discarded at the end of each file;
  - fixed error messages naming files by position, exit code 3 for an
    internal error;
  - `flow_pcap` gives endpoint values only on request; the replay tool does
    not request them;
  - documentation: NF3 restated with the corrected per-datagram sign, NF6
    added, the receiver's known issue (NF3-issue) and the archived D14
    discrepancy documented; the receiver is unchanged.
- NetFlow v5 input (`add-netflow-v5-input`, OE5, RF-23 to RF-28):
  - the `sflow` service also receives NetFlow v5 on
    `NETSCANNER_NETFLOW_PORTS` (2055 by default, published on the same bind
    address); the protocol is decided by the header, never by the port;
  - a decoder for the 24-byte header and 48-byte records, tolerant to
    truncated, inconsistent and malformed datagrams;
  - exporter attribution by port (`NETSCANNER_NETFLOW_EXPORTERS`, an address
    the inventory holds) or, where enabled and preserved, by source address,
    inferred with its evidence; unattributed datagrams are dropped as
    `unknown_exporter` and counted per port;
  - sampling from each header; flows placed in time with `sys_uptime`,
    spread over the intervals they cross, with provisional intervals; lost
    flows from `flow_sequence`;
  - one flow record model for both sources: counted NetFlow values are
    observed, sampled and apportioned ones inferred, and the sources are never
    added together; sFlow results are unchanged, checked against a recorded
    baseline;
  - deviations per source, the receiver status with port assignments, drops
    per port, lost flows and clock offsets, and the web page marking the
    source and origin of every value, in Spanish and English;
  - `python -m netscanner.sflow.coherence --source netflow --counters snmp`
    compares NetFlow bytes with SNMP-polled counters;
  - lab: a synthetic NetFlow v5 generator from `lab-srx-01`; the census
    counts NetFlow v5 records, sampling modes and lost flows;
  - hypotheses NF1 to NF5 on the Juniper firewall as exporter, and the set-up with real
    devices in the README.

- Traffic analysis with sFlow v5 (`add-sflow-analysis`, OE5, RF-23 to
  RF-27):
  - a separate `sflow` service, listening on the UDP ports of
    `NETSCANNER_SFLOW_PORTS` (one port or one range, 6343 by default) and
    published on `NETSCANNER_SFLOW_BIND_ADDRESS` (loopback by default); the
    deployment and stack tests allow exactly those UDP ports besides `web`;
  - acceptance by the agent address among every address the inventory
    holds for a device in scope; the UDP source address is recorded as
    unreliable, because Docker Desktop rewrites it; NetFlow v5 and v9,
    IPFIX and other sFlow versions are counted per protocol and dropped;
  - an own bounds-checked decoder; interval aggregates per interface and
    top senders, receivers and protocols, estimated with each sample's
    own rate (`sflow-sample-scaling`, inferred, with error); counter
    samples as observed values; migration 0008;
  - deviations computed when reading (`sflow-mean-deviation`), the
    `/api/traffic` routes, and the *Traffic* page in Spanish and English,
    with uPlot 1.6.32 (MIT) loaded by that page only;
  - the lab generator `lab-sflow` in `lab-sw-01`'s network namespace;
  - `scripts/flow_census.py`, `scripts/flow_replay.py` and
    `python -m netscanner.sflow.coherence` to check a real capture without
    reading its content.

- Topology view (`add-topology-view`, RF-19, RF-21, RF-28 to RF-30):
  - `GET /api/topology`, behind the session, computed when reading from the
    inventory and the LLDP and CDP neighbour entries, with no SNMP query and
    nothing stored; ceiling `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` (422
    `topology_limit` above it);
  - nodes for managed devices (marked "no known adjacencies" when no link
    touches them), unmanaged neighbours merged by chassis or CDP device id
    (`topology-same-chassis`, inferred) and ambiguous nodes for conflicting
    matches; links confirmed when two devices report each other with
    coherent ports (`topology-mutual-adjacency`, inferred), one-sided
    otherwise; stale elements marked; groups of three or more unmanaged
    neighbours of one kind on one device;
  - topology page with Cytoscape.js 3.35.0 (MIT, pinned exactly, its own
    chunk): legend, detail panel, stale filter, collapsible groups, zoom and
    fit, and tables of nodes and links as the keyboard alternative, in
    Spanish and English;
  - the neighbour view of every device is read in one snapshot;
  - lab: a third synthetic switch `lab-sw-03` (10.99.0.4) with a confirmed
    link to `lab-sw-01`, `lab-ap-01` seen by both switches and a group of
    four phones; the end-to-end run discovers four devices; the stack test
    reads the topology.

- Neighbours of a device (`add-device-neighbors`, RF-05, RF-06, RF-11,
  RF-28, RF-29):
  - `GET /api/devices/{id}/neighbors`, behind the session, built when
    reading from stored data with no SNMP query: each LLDP and CDP entry
    with its provenance, local port (mapped interface, failure reason or
    not evaluated), subtype names, capabilities decoded per protocol, and
    advertised management addresses;
  - match with the inventory by LLDP chassis id or by a known management
    address, always inferred, with methods `neighbor-chassis-id` and
    `neighbor-management-address` and their evidence; a conflict when they
    point to different devices, never a link;
  - for an unlinked neighbour, the result of each advertised address in the
    latest discovery run that recorded it, or why it was never a candidate;
    the state of the neighbour tables when there is none;
  - discovery now stores, from queries it already made, the IPv4
    management address of CDP entries, the confirmed absence of LLDP
    management addresses, and the remote system description
    (`lldpRemSysDesc`, migration `0007`);
  - web interface: neighbours section in the device detail, in Spanish and
    English, with capabilities as readable names, a link to the matched
    device marked as inferred, conflicts and candidacy results;
  - lab: `lab-sw-01` gets three more LLDP neighbours (`srx-01` from values
    derived from its capture, `lab-ph-01` advertising the silent address,
    `lab-cam-01` without management address); `lab-ap-01` capabilities
    corrected to WLAN access point; the stack test reads the neighbours of
    `lab-sw-01`.

- Interface monitoring (`add-interface-polling`, RF-07, RF-28, RF-29):
  - selection of the interfaces to monitor (`monitored_interfaces`, one
    active period per interface, ceiling `NETSCANNER_MONITOR_MAX_INTERFACES`);
  - polling cycles in the collector, next to discovery and with the same
    SNMP client (one request in flight per device, shared device limit),
    every `NETSCANNER_MONITOR_INTERVAL` seconds from the previous start, a
    60 s pause after a cycle that overran and a warning after three;
  - GET requests only, batches of up to 4 interfaces with `sysUpTime.0`,
    64-bit counters with a fallback to 32-bit, `tooBig` split, a silent
    device skipped for the rest of the cycle, a datagram budget per cycle
    (`NETSCANNER_MONITOR_MAX_DATAGRAMS`), scope and credential checks;
  - samples stored with their query records; rates computed when reading,
    observed or inferred with method, flags and evidence (32-bit counters
    whose number of wraps cannot be decided are inferred and `unreliable`);
  - agent restarts recorded and checked against the next complete discovery
    (`mapping_not_verified`, `mapping_changed`); retention of samples
    (`NETSCANNER_MONITOR_RETENTION`, hourly, in batches);
  - API: `PUT /api/interfaces/{id}/monitoring`, `GET /api/monitoring` (with
    the reason of the latest gap, the overrun count and the ceiling) and
    `GET /api/interfaces/{id}/rates` with signed cursors; `GET /api/runs`
    lists polling cycles only with `?kind=polling`;
  - web interface: monitoring switch in the device detail and a monitoring
    page refreshed every 30 s, in Spanish and English;
  - migration `0006`; lab switches with moving counters and uptime (snmpsim
    `numeric`), marked synthetic in the manifest; the stack test polls the
    lab; `docs/architecture.md` describes the rules, the load and the
    hypotheses to verify on real devices.

- Administrator authentication (`add-admin-authentication`, RNF-05, RNF-01,
  RNF-04):
  - one local administrator, created and reset only from the server console
    (`python -m netscanner.admin create` / `reset-password`, password read
    twice without echo or once with `--password-stdin`), stored as an
    Argon2id hash (`argon2-cffi` 25.1.0, RFC 9106 low-memory profile);
  - server-side sessions in an `HttpOnly`, `SameSite=Strict`, `Secure`
    cookie, stored by token hash, with idle (8 h) and absolute (24 h) expiry,
    logout and revocation on password reset; `NETSCANNER_SESSION_*`
    settings, and the API refuses to start with the cookie not `Secure`
    unless `NETSCANNER_WEB_BIND` is a loopback address;
  - every `/api` route requires a session except health, status, login and
    logout, proved by a test that enumerates every route; protected
    responses are not cached;
  - cross-site protection (`X-NetScanner-Request` header and allowed origins
    from configuration, `NETSCANNER_PUBLIC_ORIGIN` behind a TLS proxy) and a
    guessing limit per source address (5 failures in 15 minutes);
  - login screen, return to the open page after the session expires, user
    name and logout in the header, in Spanish and English;
  - migration `0005` (`admin_account`, `sessions`, `login_attempts`);
  - a static test that `web` is the only service publishing a host port in
    both Compose files; the stack test now covers the authentication
    sequence through the web port.

- Discovery and basic inventory (`add-discovery-and-basic-inventory`, RF-01
  to RF-05, RF-11, RF-12 collection, RF-29, RNF-01, RNF-03, RNF-06):
  - scope policy (`netscanner.scope`): allowed and excluded ranges, deny by
    default, special addresses refused, scope frozen per run, and
    `AuthorizedTarget` as the only way to the SNMP transport, re-checked
    before every datagram and enforced by architecture tests;
  - a lab-only guard: until `add-admin-authentication`, allowed ranges must
    be inside 10.99.0.0/24 or loopback;
  - operational limits per run (candidates, devices, SNMP datagrams
    including retries and probes, depth) below server ceilings
    (`NETSCANNER_DISCOVERY_*`); retries moved from PySNMP into the walker so
    every datagram is counted;
  - one SNMP credential set encrypted at rest (Fernet, key derived from
    `NETSCANNER_SECRET_KEY`, now at least 32 characters), write-only through
    the API, decrypted only by the SNMP adapter; migration `0004`;
  - discovery runs executed by the collector (`FOR UPDATE SKIP LOCKED`, one
    active run, interrupted runs marked at start): system group,
    interfaces, addresses, ENTITY-MIB model, LLDP, CDP and IP-MAC tables
    with their fallbacks, candidates from LLDP, CDP and optionally IP-MAC
    entries, and a recorded reason for every candidate not queried;
  - a narrow Juniper model rule (`netscanner.vendors.juniper`, method
    `juniper-sysdescr-pattern`) based only on the `srx-01` capture format;
  - API routes under `/api` for settings, the credential, runs, devices and
    status (lab mode), with validation errors that never echo values;
  - web screens for settings, discovery, the device list and the device
    detail, with a `Provenance` component (observed or inferred, age, stale
    mark, method and evidence on demand) and a lab mode banner, in Spanish
    and English; React Router 8.4.0 pinned;
  - lab: `lab-sw-01` gains a small synthetic `ipNetToPhysicalTable`, so
    IP-MAC following reaches a silent lab address;
  - the stack test runs with `docker-compose.lab.yml` and discovers the lab
    through the API; `docs/architecture.md` describes scope enforcement and
    credential handling.
- Read-only SNMP client (`add-snmp-client-and-lab`, RF-06, RNF-01, RNF-02,
  RNF-04, RNF-06): package `netscanner.snmp` with a project-owned client
  interface and a PySNMP 7.1.32 implementation. It uses GET and GETBULK
  only, supports SNMPv2c and SNMPv3 (SHA-family authentication, AES
  privacy) and refuses SNMPv1, MD5 and DES.
- Table walks classified by a column probe, never the table node: `ok`,
  `empty`, `not_available`, `partial`, `no_response` and `error`, with the
  indicator and a fixed vocabulary of error categories (timeouts, error
  statuses, SNMPv3 reports, non-increasing OIDs, row limit). Migration
  `0003` adds the indicator `value_returned`.
- Load limits: one request in flight per device, a global device limit,
  max-repetitions 25 (at most 50), timeout, retries and a row limit, set
  through `NETSCANNER_SNMP_*` settings. Credentials are held in memory only,
  masked in logs while in use, and proven absent by canary tests.
- SNMP lab (`lab/`):
  - the real, anonymised `srx-01` (a Juniper firewall) and two
    synthetic switches generated reproducibly from it;
  - a manifest of origins and a README of limitations and pending
    hypotheses;
  - a pinned snmpsim image, and `docker-compose.lab.yml` putting each
    device on its own address in 10.99.0.0/24;
  - a pytest fixture, and a scripted SNMP agent for what snmpsim cannot
    reproduce.
- Library decision `docs/decisions/snmp-library.md`, measured against
  Net-SNMP. Vendor note `docs/vendors/juniper-firewall.md`, with the status of
  hypotheses H1 to H6.
- Confidentiality check: contiguous netmasks allowed only in the
  `ipAdEntNetMask` column of lab data files.
- Data provenance model (`add-data-provenance-model`, RF-28, RF-06 storage,
  RF-29, RF-30, OE1, OE6): migration `0002` with collection runs, SNMP query
  records, devices, identity resolutions and conflicts, devices reached per
  run, device addresses, interfaces, LLDP/CDP neighbour entries, IP-MAC
  entries and evaluation snapshots.
- Every stored datum points to the query that first produced it and the one
  that last confirmed it, per group of fields, and is observed or inferred.
  Inferred data carries its method and evidence with snapshots; database
  constraints and composite foreign keys reject data without a source, from
  another device's query or inferred without evidence.
- Order-independent upsert rules (first and last seen moved with their
  queries, confirmed absence versus not retrieved, carried fields), per-row
  validation with rejected counts, and query outcomes `ok`, `empty`,
  `not_available`, `no_response`, `partial` and `error` with their
  indicators or error categories.
- Device identity by LLDP chassis id or address recorded as an inferred
  resolution; contradictions recorded as conflicts without merging devices.
  Vendor name inferred from the enterprise number (generic agents and
  unknown numbers stay unknown); model from ENTITY-MIB or inferred from
  `sysDescr` fragments.
- Reads with origin, source, method, age, staleness and presence; setting
  `NETSCANNER_STALE_AFTER` (default `P7D`). Stale data is never deleted.
- Run reports and evaluation snapshots taken at `REPEATABLE READ` under an
  advisory lock when a run closes.
- Data minimisation: no `sysContact`, `sysLocation`, serial numbers or
  secrets stored, proven by canary tests. `docs/provenance.md` and
  `docs/vendors/README.md` (template and pending hypotheses H1 to H3).

- Project skeleton (`setup-project-skeleton`): monorepo with `backend/`,
  `frontend/`, `scripts/` and `docs/`.
- Docker Compose deployment with `db` (`postgres:17-alpine`), a one-shot
  `migrate` step, `api`, `collector` and `web`; health checks, non-root
  containers, only `web` published (default `127.0.0.1:8080`, configurable
  with `NETSCANNER_WEB_BIND`), data in a named volume.
- Web image based on `nginxinc/nginx-unprivileged:1.30-alpine` (current
  stable nginx minor at the time of this change), proxying `/api` to `api`.
- Backend (Python 3.12, FastAPI): `GET /api/health` answering 200
  `{"status": "ok", "database": "ok"}` or 503
  `{"status": "degraded", "database": "unavailable"}`, recovery after a
  database restart, generic 500/503 error bodies.
- Collector placeholder that connects to the database, idles, reconnects with
  exponential backoff (1 s to 30 s) and stops cleanly on SIGTERM.
- Alembic with an empty baseline revision.
- Configuration through `NETSCANNER_*` environment variables and
  `.env.example`; required secrets have no default and the services refuse
  to start when they are missing, empty or still `change-me`. Secrets are
  masked in logs and never echoed in validation or database errors, proven
  by canary tests.
- Web interface shell (React, TypeScript, Vite) with application name,
  navigation area, API status indicator and Spanish/English translations
  (browser language detection, Spanish fallback, choice remembered).
- Confidentiality safeguards: `scripts/check_confidentiality.py` (IPv4,
  IPv6, MAC addresses, local confidential terms, narrow allowlist),
  gitleaks, ignore rules for raw network data and
  `docs/confidentiality.md`.
- Apache License 2.0 (`LICENSE`, `NOTICE`), SPDX headers with the UNIR TFE
  statement and `scripts/check_headers.py`.
- Pre-commit hooks, automated stack test (`scripts/stack_test.py`) and a
  GitHub Actions workflow running linting, tests, repository checks, the
  stack test and `openspec validate --all --strict`.

### Changed

- Devices of the evaluation network are identified only by their vendor
  (`sanitize-lab-device-identity`):
  - the anonymised `srx-01` capture gets a synthetic `sysDescr` and
    `lldpLocSysDesc` (model `lab00`, release `JUNOS 0.0R0.0`, no build-date field
    or copyright years) and a `sysObjectID` outside the Juniper product branch;
  - the synthetic switches use the generic models `lab01` and `lab02` and generic
    enterprise object identifiers;
  - test fixtures, the docs, the manifest and the archived OpenSpec changes no
    longer hold a real model, release or product object identifier;
  - the Juniper model rule and vendor inference behave as before, now on the
    synthetic values;
  - new identity step of the anonymisation, `lab/sanitize_identity.py`;
  - new device identity rule in `scripts/check_confidentiality.py`: it rejects
    model numbers of Juniper and Fortinet families, Junos-style releases,
    build-date fields, vendor copyright years and product object identifiers
    in every file, allowing only the lab's synthetic values and never printing
    the value;
  - the vendor note is renamed `docs/vendors/juniper-firewall.md`;
  - the earlier entries of this changelog are rewritten without those values;
  - Git history is not rewritten.
- **Breaking for direct database queries:** migration 0009 renames
  `sflow_receptions` to `flow_receptions` (`agent_address` becomes
  `exporter_address`) and `sflow_drops` to `flow_drops`; the aggregates gain
  the traffic interval and the basis. Existing sFlow data is kept, and the
  API only gains fields (`add-netflow-v5-input`).
- A port in both `NETSCANNER_SFLOW_PORTS` and `NETSCANNER_NETFLOW_PORTS` stops
  every service at start-up; a port of `NETSCANNER_SFLOW_PORTS` that receives
  NetFlow must move to `NETSCANNER_NETFLOW_PORTS` (see the README).
- NetFlow v5 is no longer dropped as `other_protocol`; a NetFlow v5 datagram
  whose length does not match its count is counted as `malformed`.
- The start-up log no longer shows `sflow_bind_address` or `web_bind`, which
  are the host side only; `sflow` logs what it listens on inside the container.

- The status endpoint reports `authentication` and whether the
  administrator exists, instead of lab mode.
- Planned change sequence: `add-admin-authentication` comes before
  `add-interface-polling`, because the first real run needs it.

### Removed

- Lab mode: the lab-only scope guard (allowed ranges restricted to
  10.99.0.0/24 and loopback) and the lab mode notice, now that every
  administrative route requires a session. Every other scope rule is
  unchanged.

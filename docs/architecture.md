# Architecture notes

This page records architectural guarantees that the code alone does not make
obvious. Each section says what is guaranteed, how it is tested and what is
not covered. Design decisions are in the OpenSpec changes under `openspec/`.

## Scope enforcement and credential handling

From `add-discovery-and-basic-inventory` (RF-01, RNF-01, RNF-03, RNF-06).
Scope and credentials are security preconditions of discovery, so no SNMP
request is sent without both.

### Packages and dependency direction

| Package | Role | May not |
|---------|------|---------|
| `netscanner.scope` | Scope policy, authorised targets, lab guard, settings validation. Pure code, no I/O | — |
| `netscanner.credential_store` | Encrypted credential table, write-only service, `CredentialResolver` | be used for decryption outside `netscanner.snmp` |
| `netscanner.snmp` | Client interface and walker; `pysnmp_client` is the only module importing PySNMP | take a plain address |
| `netscanner.discovery` | Run engine, mapping to the store, CDP parsing | import PySNMP or decrypt credentials |
| `netscanner.vendors` | Vendor rules, one module per vendor (only Juniper's `sysDescr` model rule today) | apply to a vendor without a verified capture |
| `netscanner.neighbors` | Neighbour view of a device, computed when reading from stored data: local port, decoded capabilities, inferred match with the inventory, candidacy result (`add-device-neighbors`) | write anything or send an SNMP query |
| `netscanner.collector` | Claims pending runs and runs them | — |
| `netscanner.api` | Settings, credential, runs, inventory, status | obtain an SNMP client |

### Scope: what is guaranteed

- **Deny by default.** An address may be queried only if it is inside an
  allowed range and outside every exclusion. Unspecified, loopback (unless
  allowed), multicast, limited broadcast, link-local addresses and the
  network and broadcast addresses of allowed ranges of /30 or shorter are
  refused. The checks run in a fixed order, giving `special_address`, then
  `excluded`, then `out_of_scope`.
- **Frozen per run.** A run uses the scope and limits copied into its
  parameters when it was created, never the current settings.
- **One way to the transport.** The SNMP client takes only an
  `AuthorizedTarget`, which `ScopePolicy.authorize` alone can build: the
  constructor requires a private token. The target keeps a reference to the
  run's policy, and the adapter checks that policy again before every
  datagram, including retries and probes. The address sent is always the
  target's address.
- **Test mapping cannot widen the scope.** The optional `endpoint_for`
  argument, which maps lab addresses to local ports in tests, is applied
  after the scope check, and production code never passes it.
- **No lab-only guard any more.** Until `add-admin-authentication`,
  allowed ranges had to be inside 10.99.0.0/24 or loopback. That change
  removed the guard, because every administrative route now needs a session
  (see the authentication section below); every other rule here is unchanged.
- **Checks before any datagram.** A run fails before sending anything when
  its scope is empty (`empty_scope`), cannot be built from its stored ranges
  (`scope_not_allowed`),
  without frozen limits or with limits above the current ceilings
  (`limits_not_allowed`), or when its credential cannot be decrypted
  (`credential_unreadable`).
- **Bounded load.** Candidates, devices queried, SNMP datagrams (retries and
  probes included) and depth are limited per run, below ceilings set in the
  server's environment.

### Credentials: what is guaranteed

- **Encrypted at rest.** The secret fields are stored as a Fernet token.
  The encryption key and a key identifier are derived from
  `NETSCANNER_SECRET_KEY` with HKDF-SHA256. The identifier tells whether the
  stored token was made with the current key without decrypting it, and does
  not reveal the key.
- **Write-only through the API.** `PUT /api/settings/credential` takes the
  secret fields. `GET` returns only the version, the SNMPv3 user, level and
  protocols, the update time and `usable`. No response contains a secret.
  Validation errors name the field, never the value.
- **Decrypted only by the SNMP adapter.** `CredentialResolver.resolve` is
  called only from `netscanner.snmp`, when a device session opens. The
  resolver registers the secret values with the log-masking filter before it
  returns them.
- **Runs keep their own credential.** A run stores only the credential's
  identifier. Replacing the credential while a run is active keeps the old
  row, inactive, until no pending or running run references it, and then
  deletes it.
- **No device data in errors.** An exception while processing one device is
  recorded in the run summary with the target address, the stage and the
  exception's class name only. Its message, arguments and traceback are
  never stored nor logged.

### How it is tested

| Guarantee | Tests |
|-----------|-------|
| Scope rules and check order, over IPv4 and IPv6 | `backend/tests/test_scope.py` |
| No datagram to an out-of-scope address; retries and probes to the same address | `backend/tests/test_scope_enforcement.py`: an agent with a canary community behind an out-of-scope address receives zero datagrams |
| Dependency rules of the table above | `backend/tests/test_architecture.py`: AST rules over every production module, each also run against an offending sample |
| Run start checks before any datagram | `backend/tests/test_discovery_runs.py`: scripted agents count zero requests |
| Out-of-scope neighbour never queried in a whole lab run | `backend/tests/test_discovery_lab.py`: a canary agent behind 203.0.113.10 must receive nothing |
| No secret in clear text, logs, parameters, summaries, queries, reports, snapshots or any table | `test_credential_store.py` and the canary tests in `test_discovery_runs.py` |
| No secret in any API response | `test_api_routes.py`: every route read after a run with a canary community |
| Write-only screens | `frontend/src/pages.test.tsx`: secret fields start empty and are cleared after sending |
| The whole path in Compose | `scripts/stack_test.py` with `docker-compose.lab.yml` |

### What is not covered

- **Python cannot make a class unforgeable.** Reflection (`object.__new__`,
  reading the private token) can still build an `AuthorizedTarget`. The
  claim is "guaranteed by design and verified by automated tests", not
  "impossible".
- **Static analysis has limits.** The architecture tests forbid `importlib`
  and `__import__`, but `getattr` tricks or code generated at run time are
  not seen.
- **Routing is not checked.** The scope is about addresses. If the network
  routes or translates an allowed address to another host, NetScanner
  cannot tell.
- **Whoever has the administrator's session can query real networks.** Since
  the lab-only guard was removed, the scope rules above bound what a run may
  reach, and the session (next section) bounds who may start one.
- **Secrets in memory.** While a device session is open, the decrypted
  credential is in the process memory and inside PySNMP's objects. Python
  strings cannot be wiped.
- **The secret key is in the environment.** Whoever can read the
  containers' environment or the `.env` file can decrypt the stored
  credential. There is no key rotation: after changing
  `NETSCANNER_SECRET_KEY`, the credential is reported as `usable: false` and
  must be entered again.
- **No TLS** between the browser and the web service in the recommended
  local deployment.

## Administrator authentication

From `add-admin-authentication` (RNF-05, RNF-01, RNF-04).

### What is guaranteed

- **One administrator, managed from the server console.** `python -m
  netscanner.admin create` and `reset-password` read the password twice
  without echo, or once from standard input; it is never a command-line
  argument. No route creates or changes the account. The password is stored
  only as an Argon2id hash (RFC 9106 low-memory profile), rehashed on login
  when the parameters are outdated.
- **Every route closed by default.** The `/api` router requires a session for
  every route except `GET /api/health`, `GET /api/status`, `POST
  /api/auth/login` and `POST /api/auth/logout`. A new route added to it is
  protected without further code. Protected responses carry
  `Cache-Control: no-store`.
- **Server-side sessions.** The browser holds a random 32-byte token in the
  `netscanner_session` cookie (`HttpOnly`, `SameSite=Strict`, `Secure` by
  default, `Path=/`, no `Max-Age`); the database holds only its SHA-256. A
  session ends after 8 hours without use, 24 hours after login, on logout or
  on a password reset, which ends every session in the same transaction.
  Each login creates a new session.
- **The same answer whatever was wrong.** An unknown user name, a missing
  account and a wrong password give the same 401 body, and each performs
  exactly one Argon2id verification, against the stored hash or a fixed
  dummy hash.
- **Cross-site requests refused.** `POST`, `PUT`, `PATCH` and `DELETE` need
  `X-NetScanner-Request: 1` and, when `Origin` is sent, an allowed origin:
  `NETSCANNER_PUBLIC_ORIGIN` if set, otherwise `http://localhost:<port>` and
  `http://127.0.0.1:<port>` for the port of `NETSCANNER_WEB_BIND`. Allowed
  origins come from configuration only, never from forwarded headers. With
  `SameSite=Strict` this gives two independent barriers.
- **Guessing limited.** Five failed logins from one source address within
  15 minutes give 429 with `Retry-After`; the account is never locked. The
  source address is the last `X-Forwarded-For` entry, the one nginx appends,
  or the connection address when that entry is missing or invalid. Attempts
  are logged without the password.
- **No insecure cookie across the network by accident.** The API refuses to
  start with `NETSCANNER_SESSION_COOKIE_SECURE=false` unless
  `NETSCANNER_WEB_BIND` is a loopback address.
- **Only nginx reaches the API.** `web` is the only service that publishes a
  host port, and no service uses the host network, in both Compose files.
  The cookie, origin and source address rules above rely on it.

### How it is tested

| Guarantee | Tests |
|-----------|-------|
| Every route outside the public list answers 401 without a session, with `no-store`, and changes nothing | `backend/tests/test_auth.py`: the route enumeration test calls every route of the application; a route it cannot call fails the test and is named |
| Cookie attributes, token stored as a hash, new session per login, idle and absolute expiry, logout | `backend/tests/test_auth.py` |
| One Argon2id verification per login path, similar timing | `backend/tests/test_auth.py`: a counting hasher, and the median of several runs with a generous tolerance |
| Guessing limit and `X-Forwarded-For` parsing (forged first entries, spaces, IPv6, malformed values) | `backend/tests/test_auth.py` |
| Cross-site check, local origins, `NETSCANNER_PUBLIC_ORIGIN`, forwarded headers ignored | `backend/tests/test_auth.py` and `backend/tests/test_auth_settings.py` |
| Console commands, password rules, the password never echoed nor stored in clear | `backend/tests/test_admin_commands.py` (with a canary password over tables, logs and responses) |
| `Secure` off only with a loopback bind address | `backend/tests/test_auth_settings.py` |
| Only `argon2` in `netscanner.auth`; no other module reads the cookie | `backend/tests/test_architecture.py` |
| Only `web` publishes a host port | `backend/tests/test_deployment.py` reads both Compose files; the stack test checks the running stack |
| Real ranges need a session | `backend/tests/test_auth.py`: 198.51.100.0/24 answers 401 without a session and is saved with one |
| Login screen, generic failure, 429 time, no-account message, return to the page after expiry, logout | `frontend/src/login.test.tsx` |
| The whole sequence through the web port | `scripts/stack_test.py`: 401 before login, login, cross-site refusal, a lab run, logout, 401 again |

### What is not covered

- **No TLS in the application.** Credentials and cookies travel in clear over
  HTTP. Beyond the local machine a reverse proxy with TLS is required; the
  `Secure` cookie makes plain HTTP across the network fail instead of
  working insecurely.
- **Whether the browser keeps a `Secure` cookie on `http://localhost`.**
  Current Chromium and Firefox do and Safari does not (MDN). Checked by hand
  (task 7.3 of the change) in Google Chrome 157.0.8103.51 (64-bit) on
  Windows: at `http://localhost:8080` the `netscanner_session` cookie is kept
  with `HttpOnly`, `Secure`, `SameSite=Strict` and `Path=/`, and the session
  survives a reload and opening Devices. Other browsers are not checked.
- **The bind address check is about configuration.** A hand-edited `ports:`
  in the Compose file is not detected at start; the static deployment test
  and the stack test check the files and the running stack.
- **Rate limiting behind an outer proxy.** The last `X-Forwarded-For` entry is
  then the proxy's address, so every client shares one window: an attacker
  can delay the administrator's login for up to 15 minutes. Trusting an
  outer proxy's header is deferred until such a proxy is used.
- **Several addresses can each try five times per window.** Accepted for a
  single-administrator tool; Argon2id keeps each attempt expensive.
- **Idle expiry can be up to a minute late**, because the last use is written
  at most once a minute.
- **One administrator, no recovery through the network.** A lost password is
  reset from the server console, by design.

## Interface polling

From `add-interface-polling` (RF-07, RF-28, RF-29). Only interfaces that the
administrator selects are polled. The collector reads their counters every
`NETSCANNER_MONITOR_INTERVAL` seconds and stores raw samples; rates are
computed when they are read, so a change to the rules applies to every
stored sample.

### Load per cycle

Each cycle sends SNMP GET requests only. A request carries `sysUpTime.0` and
eight objects per interface: the in and out octets (`ifHCInOctets`/
`ifHCOutOctets`, or `ifInOctets`/`ifOutOctets` for devices with 32-bit
counters only), errors and discards in and out, `ifOperStatus` and
`ifCounterDiscontinuityTime`. With `NETSCANNER_MONITOR_MAX_VARBINDS=33` a
request holds 4 interfaces of one device; batches never mix devices. The
discovery loop and the polling loop share one SNMP client, so one request in
flight per device and `NETSCANNER_SNMP_MAX_DEVICES` hold for both together.

| 100 interfaces spread over | GET requests | Sent, best case | Sent, base worst case (1 retry, every attempt times out, SNMPv3) |
|----------------------------|--------------|-----------------|------------------------------------------------|
| 1 device | 25 | 25 | 75 |
| 25 devices × 4 | 25 | 25 | 75 |
| 50 devices × 2 | 50 | 50 | 150 |
| 100 devices × 1 | 100 | 100 | 300 |

Responses double the traffic on the network but are not counted. A 32-bit
fallback adds one request per affected batch in the first cycle, and a
`tooBig` answer splits the batch in halves, so the real figure can be higher.
A device that does not answer one batch is not sent its other batches in that
cycle. `NETSCANNER_MONITOR_MAX_DATAGRAMS` is the effective limit: when it
does not cover the next request, the remaining interfaces are recorded as
`limit_reached` and the cycle still completes.

**Sizing the budget for a real selection.** Count the requests: for each
device, the number of selected interfaces divided by 4, rounded up; add them.
The base worst case is that number times `(1 + NETSCANNER_SNMP_RETRIES)`,
plus one per request with SNMPv3. Set the budget to about twice the base
worst case, and agree that figure, the interval and the selection with the
network administrators before the first poll (hypothesis HP6). The 2000
default is a lab value.

A cycle that lasts longer than the interval makes the next one start 60
seconds after it ends, never back to back; the late cycle records `overrun`
and `late_by_s`, three in a row log a warning, and the monitoring page shows
the count.

### Rate rules

For each pair of consecutive samples of the same selection, the first rule
that holds decides:

| Rule | Result | What it guarantees |
|------|--------|--------------------|
| 0. `Δt ≤ 0` | no rate, `invalid_interval` | no division by a zero or negative interval |
| 1. `sysUpTime` missing in either sample | no rate, `restart_unknown` | a restart is never ignored for lack of data |
| 2. `sysUpTime` lower than before, or lower than `Δt − 5 s` | no rate, `agent_restart` | counters reset by an agent restart never give a rate |
| 3. `ifCounterDiscontinuityTime` changed | no rate, `counter_discontinuity`; missing in either sample: flag `discontinuity_unknown` | a discontinuity the agent reports is never crossed; when it cannot report one, the rate says so |
| 4. Counter width changed | no rate, `counter_width_changed` | 32-bit and 64-bit values are never subtracted |
| 5. 64-bit octets | decrease: `counter_reset`; otherwise observed (`counter-delta`), `above_speed` and `unreliable` above the speed bound | a 64-bit counter cannot wrap in practice, so the increment is determined |
| 6. 32-bit octets | observed when exactly one number of wraps fits the speed bound (`counter-delta` or `counter32-single-wrap`); otherwise the minimum increment, inferred (`counter32-minimum-increment`) and `unreliable`, plus `above_speed` when no increment fits | a rate is called observed only when the data determine it |
| 7. Errors and discards | the minimum increment and the rate per second, inferred; a decrease gives no value (`counter_decrease`) | no bound applies to packet counts, so their wraps are never claimed as known |

The speed bound is the speed of the interface times `Δt`, divided by 8, plus
10 % for timing jitter, and it is used only for `ethernetCsmacd` and
`ieee8023adLag` interfaces (hypothesis HP7). The arithmetic is exact
(fractions), so the edges of the rules are decided exactly.

**Convention for observed rates.** A rate is *observed* when the stored
values determine the number of counter wraps in the interval: a 64-bit
counter, or a 32-bit counter whose speed bound leaves one possible number of
wraps. Otherwise it is *inferred*: the minimum increment compatible with both
values, with the speed, interface type, interval and both raw values as
evidence, and flagged `unreliable` for traffic. With 32-bit counters at
1 Gbit/s this is the normal case for every interval of 38.2 s or more. A pair
that is not a rate is a gap with its reason, and the monitoring list gives
the reason of the latest gap.

### How it is tested

| Guarantee | Tests |
|-----------|-------|
| The rules above, their order and edges, the evidence | `backend/tests/test_polling_rates.py` (pure functions, exact edges) |
| Batches, fallback, `tooBig`, silent devices, budget, scope and credential, no write to inventory tables, one device failing alone | `backend/tests/test_polling_cycle.py` against scripted agents |
| Interval, 60 s pause, overrun warning, both loops sharing the client and the device limit, interruption and clean stop | `backend/tests/test_collector_polling.py` |
| Restart records and their check after discovery | `backend/tests/test_polling_restarts.py` |
| Retention | `backend/tests/test_polling_retention.py` |
| Monitoring API, statuses, gaps, pages and cursors | `backend/tests/test_monitoring_api.py` |
| The same settings in `api` and `collector` | `backend/tests/test_deployment.py` and the stack test |
| Monitoring switch and page | `frontend/src/monitoring.test.tsx` |
| The lab's moving counters and a restart of its simulator | `backend/tests/test_lab_counters.py`, `scripts/tests/test_lab_generator.py` |
| Observed rates on `lab-sw-01`, inferred and unreliable on `lab-sw-02`, through the web port | `scripts/stack_test.py` |

### Limitations

- **Width chosen once per selection (D3).** The counter width that answers
  first is kept for the selection. A firmware upgrade that adds 64-bit
  counters is not used until the interface is selected again.
- **A silent device costs one timed-out request per cycle (D3)**, and its
  other batches are skipped in that cycle, so none of its interfaces has a
  sample for it.
- **A cleared counter without `ifCounterDiscontinuityTime` (D8).** If the
  device does not report the discontinuity time and a counter is cleared
  without an agent restart, a 64-bit decrease is caught as `counter_reset`,
  but a cleared 32-bit counter is taken as a wrap, and any counter that has
  grown past its old value again looks like traffic. The flag
  `discontinuity_unknown` marks every rate where this can happen.
- **A full wrap of an error or discard counter (D8)** in one interval cannot
  be detected: it would need more than 2^32 events in the interval. These
  values are inferred, but not flagged `unreliable`.
- **`sysUpTime` wraps after about 497 days (D8).** The wrap is taken as an
  agent restart and costs one interval.
- **Interface identity after a restart (D9).** After an agent restart the
  samples of the selected interfaces are flagged `mapping_not_verified` until
  a later discovery with complete `ifTable` (and `ifXTable`) walks compares
  `ifName` and `ifDescr` with the copy taken at the restart. An `ifIndex`
  reused by another interface with the same names cannot be detected, and
  without a complete discovery the flag stays.
- **The lab proves the code, not the devices.** The lab's moving counters are
  invented (`lab/README.md`); how real devices answer is the subject of the
  hypotheses below.

### Hypotheses to verify on real devices

| Id | Hypothesis | How it will be verified |
|----|------------|-------------------------|
| HP1 | The Juniper firewall, Juniper switches and Fortinet firewall of the evaluation network answer `ifHCInOctets`/`ifHCOutOctets` for physical interfaces and selected logical units (FortiSwitch is not available) | First real cycle: the counter width of each sample and the query outcomes per vendor |
| HP2 | `ifIndex` is kept across agent restarts on those models | When an `agent_restart` is seen, the next discovery compares `ifName` and `ifDescr`; no device is restarted for the test |
| HP3 | 33 varbinds per GET never cause `tooBig` | Query records with `error_status:tooBig` in the first real cycles |
| HP4 | `ifCounterDiscontinuityTime` is implemented (or answered as missing) | Sample status `partial` and its missing fields per vendor |
| HP5 | Counters are updated often enough that a 300 s interval gives a stable rate | Consecutive rates of a stable link over one hour |
| HP6 | The load per cycle is acceptable for production devices | Agreed with the network administrators before the first poll, with the base worst case of the actual selection, and checked with the datagrams recorded per cycle |
| HP7 | `ifSpeed`/`ifHighSpeed` of Ethernet and LAG interfaces is their real capacity (for a LAG, the sum of its active members) | Compared with the configuration the network administrators provide; a mismatch removes that type from the speed bound |

## Neighbours of a device

From `add-device-neighbors` (RF-05, RF-06, RF-11, RF-28, RF-29). The device
detail has a neighbours section, which reads `GET
/api/devices/{device_id}/neighbors`. The route is behind the session like
every other route, and the route enumeration test checks it.

### What it is and what it is not

- **A read-only view.** `netscanner.neighbors` builds it from one
  `REPEATABLE READ` snapshot: the stored LLDP and CDP entries of the device,
  their local interface, the devices and addresses they may match, the
  discovery records of their advertised addresses, and the latest query of
  `lldpRemTable`, `lldpRemManAddrTable` and `cdpCacheTable`. It writes
  nothing and sends no SNMP query. It lives outside `netscanner.store`
  because it uses the protocol decodings of `netscanner.discovery` (LLDP in
  `mapping`, CDP in `cdp`), and the store depends on neither.
- **A match is never stored and never a fact.** An entry is linked to a
  device when its LLDP chassis id equals the device's stored one
  (`neighbor-chassis-id`), or when one of its advertised addresses is a
  stored address of the device (`neighbor-management-address`). The origin
  is always `inferred`, with evidence that names the records compared. When
  the methods point to different devices, the view reports a conflict and
  links nothing. A CDP device identifier is never compared with names.
- **Not topology.** A match links one entry to one device. Links between
  devices, one-sided links and the map belong to the topology iteration
  (RF-19 to RF-21).
- **Candidacy, per advertised address.** For an unlinked entry, the latest
  discovery run that recorded the address gives the result: the device it
  led to, a skip reason, or `unresolved`. The view also says how the address
  was reached (seed, LLDP, CDP, IP-MAC) and from which device, because a
  run records an address once, at its first appearance. When no run
  recorded any address, the view says why: `no_management_address`,
  `management_addresses_unknown` or `not_recorded`.

### What discovery stores for it

No query was added. Two values that discovery already read and dropped are
now stored, and one column was added:
- the IPv4 management address of each CDP cache row, in the `man_addr`
  group;
- the confirmed absence of LLDP management addresses, when a complete
  `lldpRemManAddrTable` answer (`ok` or `empty`, no rejected rows) has no row
  for an entry that the `lldpRemTable` query of the same run confirmed;
- the remote system description (`lldpRemSysDesc`), with migration `0007`.
  Rows stored before it read the description as unknown until the next
  query.

### How it is tested

| Guarantee | Test |
|-----------|------|
| The five neighbours of `lab-sw-01`, `srx-01` linked by both methods, `lab-sw-02` by address, `out_of_scope`, `no_response`, no address | `backend/tests/test_discovery_lab.py`, `backend/tests/test_api_routes.py` |
| Conflict, latest run wins, `unresolved`, `auth_failed`, never retrieved, not recorded, stale and absent entries, nothing written | `backend/tests/test_neighbors_view.py` |
| CDP addresses and the confirmed absence of LLDP addresses | `backend/tests/test_store_observations.py`, `backend/tests/test_cdp_rows.py` |
| Capability decoding per protocol | `backend/tests/test_neighbor_capabilities.py` |
| Migration `0007` up, down and up with a stored entry | `backend/tests/test_neighbor_schema.py` |
| Web section in both languages, capabilities as names, conflict, load error | `frontend/src/neighbors.test.tsx` |
| Through the web port in Compose | `scripts/stack_test.py` |

### Hypotheses to verify on real devices

| Id | Hypothesis | How it will be verified |
|----|------------|-------------------------|
| N1 | A device advertises to its neighbours the same chassis id subtype and value as its own `lldpLocChassisId` | For each pair of discovered devices that see each other, compare the neighbour's `remote_chassis_id` with the device's stored chassis id, per model and firmware. Until then, a missing chassis match is not evidence against a link |
| N2 | The management address a FortiSwitch or a Juniper device advertises over LLDP is one of its own addresses (its address table, or the one discovery reached it on) | List linked and unlinked neighbours whose advertised address answered, and check whether the address appears in the device's address table |

## Decoding of identifiers and text values

From `fix-lldp-binary-identifiers` (RF-28, RNF-04). `netscanner.discovery.mapping`
decodes every octet string that is stored as text, and the same rule applies
to LLDP, CDP, the system group, the interface tables and ENTITY-MIB:

- **LLDP identifiers by subtype.** networkAddress (chassis 5, port 4) is an
  IANA family octet followed by the address. Family 1 with four octets
  becomes an IPv4 address, and family 2 with sixteen octets an IPv6
  address. macAddress (chassis 4, port 3) uses colon notation. Anything that
  does not fit its subtype falls back to the text rule or to hexadecimal.
- **Text rule.** Trailing NUL padding is dropped. Valid UTF-8 whose
  characters are printable, or tab, CR or LF, is stored as text. Anything
  else is stored as lowercase hexadecimal octets separated by colons. No
  stored value contains U+FFFD.
- **Values stored before the fix** with replacement characters cannot be
  recovered: the octets they replaced are lost. The next discovery that
  reads the same row overwrites them. A device whose own chassis id was
  stored that way is matched by its address the next time it reports its
  chassis, and the chassis id is replaced, so it is not split into two
  devices.
- Before the fix, an identifier with a zero octet failed the whole
  discovery run: PostgreSQL refuses NUL in text, and that database error
  is fatal for a run. The hexadecimal fallback removes the failure.

The neighbour view also matches an LLDP neighbour whose networkAddress
chassis id decodes to a stored address of a device
(`neighbor-chassis-address`, inferred).

| Id | Hypothesis | How it will be verified |
|----|------------|-------------------------|
| N3 | A device that advertises a networkAddress chassis id, such as an IP phone, has that address among its own | For neighbours linked by `neighbor-chassis-address`, compare with the device's address table, per model and firmware |

## Topology

From `add-topology-view` (RF-19, RF-21, RF-28 to RF-30). `GET /api/topology`
and the topology page show the network as nodes and links, computed when
read, from stored data only.

### How it is built

- `netscanner.neighbors.read_all_neighbors` reads the neighbour view of every
  device in one `REPEATABLE READ` snapshot, with the same match rules as the
  device's neighbours section. `netscanner.topology.build` is a pure function
  of those views and the device list. Nothing is stored and no SNMP query is
  sent.
- **Nodes.**
  - One per managed device.
  - Unmanaged neighbours are keyed by their LLDP chassis id (subtype and
    value) or their CDP device id. Several devices reporting the same key
    are one node, inferred with `topology-same-chassis`.
  - A neighbour without an identifier is a node of its own.
  - An entry whose match is a conflict ends on an ambiguous node, never on a
    managed one.
  - LLDP and CDP reports are never merged.
- **Links.** One per adjacency (local interface, remote node, remote port).
  A link is confirmed when two managed devices report each other and each
  one's remote port is the other's own local port id (LLDP, subtype
  included) or interface name (CDP), inferred with
  `topology-mutual-adjacency`. Otherwise it is seen from one side, flagged
  `mutual_ports_disagree` when the two report each other with other ports.
  The adjacency is observed; the identity of the remote end is inferred with
  the neighbour view's methods.
- **Staleness.** An element is stale only when everything that supports it
  is stale. A managed node is stale when its system group is. Stale
  elements are marked and can be hidden, never removed.
- **Groups.** At least three unmanaged, non-ambiguous nodes of the same kind
  hanging from one single managed device. The kind comes from their
  capabilities: telephone, access point, router, switch, station, other,
  unknown. Groups are collapsed by default in the page.
- **Isolated devices.** A managed device with no link is a node marked "no
  known adjacencies" ("sin adyacencias conocidas"). It means that no device
  reported an adjacency with it over LLDP or CDP, not that it is
  disconnected. For example, the lab's `srx-01` discovered alone reports no
  neighbour, and nobody reports it. Links from MAC or ARP tables (RF-20) are
  a later change.

### Size and ceiling

The response carries summaries and ids; the full evidence of an entry comes
from the device's neighbours route.
- **Estimate:** about 0.3 KB per node and 0.5 KB per link.
- **The lab:** 11 nodes and 11 links.
- **Ceiling:** `NETSCANNER_TOPOLOGY_MAX_ELEMENTS` (5000 by default, 100 to
  50000) bounds nodes plus links. Above it the API answers 422
  `topology_limit` with the count and the ceiling, never a partial map.

### The page

- **Library.** Cytoscape.js 3.35.0 (MIT), with the built-in `cose` layout,
  loaded on the topology page only, in its own chunk.
- **Rendering.** The page turns the API response into map elements with a
  pure function (`frontend/src/topology/elements.ts`), so the map library
  never shapes the API.
- **Legend.** Node types differ by shape and link types by line style, not
  by colour alone.
- **Accessibility.** Tables of nodes and links list the same elements as the
  map and open the same detail panel: they are the keyboard and
  screen-reader way through the page.

### How it is tested

| Guarantee | Test |
|-----------|------|
| Every rule on stored fixtures (merge, ambiguous, self-report, confirmed, one-sided, ports that disagree, CDP, staleness, groups, isolated) | `backend/tests/test_topology.py` |
| The lab: confirmed `lab-sw-01`/`lab-sw-03`, one-sided links, `lab-ap-01` seen by two switches, the phone group, the stale case after a run without `lab-sw-03`, `srx-01` isolated when alone | `backend/tests/test_discovery_lab.py` |
| One read of every device equals each device's view | `backend/tests/test_discovery_lab.py` |
| Route, ceiling, setting, 401 | `backend/tests/test_topology_api.py`, `backend/tests/test_api_routes.py`, `backend/tests/test_auth.py` |
| Page, legend, panel, groups, stale filter, isolated text, tables, limit, both languages | `frontend/src/topology.test.tsx` |
| Through the web port in Compose | `scripts/stack_test.py` |

### Hypotheses to verify on real devices

| Id | Hypothesis | How it will be verified |
|----|------------|-------------------------|
| T1 | Two devices that report each other advertise as port id the same string their neighbour receives | List mutual reports flagged `mutual_ports_disagree`, per model and firmware |

## Traffic analysis (sFlow)

`add-sflow-analysis` (OE5, RF-23 to RF-27). The design is in
`openspec/changes/archive/*-add-sflow-analysis/design.md`; this section is
the operator's view.

### The receiver

- **Its own service.** `sflow` (`python -m netscanner.sflow`) runs from the
  backend image, as a non-root user, with a read-only file system. It imports
  neither the SNMP client nor the credential store, sends nothing to the
  network, and an architecture test checks both. Stopping it affects no other
  service.
- **Ports.** It listens on the UDP ports of `NETSCANNER_SFLOW_PORTS` and of
  `NETSCANNER_NETFLOW_PORTS`, one port or one contiguous range of at most 8
  each, never sharing a port, and Compose publishes exactly those, the same
  numbers, on `NETSCANNER_SFLOW_BIND_ADDRESS` (loopback by default). Besides
  `web`, they are the only published ports. The deployment test and the stack
  test check that no other port, and no TCP port, is published.
- **Order of the checks.** Size (`too_large`), total rate (`rate_limited`),
  protocol, decided by the header, never by the port (`other_protocol`, per
  protocol and version: NetFlow v9, IPFIX, sFlow 2 and 4, unknown); then for
  sFlow v5 the agent (`unknown_agent`, `ambiguous_agent`, `out_of_scope`) and
  for NetFlow v5 the exporter (`unknown_exporter`, `out_of_scope`); the rate per
  agent or exporter (`rate_limited`); decoding (`malformed`). Drops are counted
  per interval, reason, protocol and, for NetFlow, listen port only: no
  address and no byte of a dropped datagram is stored or logged.

### Which device a datagram belongs to

- **By the agent address, never by the source address.** The agent address
  in the sFlow header is matched with every address the inventory holds for
  a device: its management address and every address of its own IP address
  table, which discovery already stores. Loopback, link-local, unspecified
  and multicast addresses match no device. An address reported by two
  devices in the same discovery run is ambiguous; one reported in different
  runs belongs to the device of the latest run. The device must be in scope
  by its management address. The map is refreshed every 60 seconds.
- **Docker Desktop rewrites the UDP source address.** A capture test on a
  Windows workstation showed datagrams sent to a port published by Docker
  Desktop arriving with the address of Docker's bridge gateway, whoever sent
  them. Docker Engine on Linux, the intended deployment, normally keeps the
  source address, but not with its userland proxy or with NAT in front of
  the server (hypothesis S3). The source address is therefore recorded in
  the reception record only as the last one seen, marked unreliable, and
  used for nothing.
- **Nothing is authenticated.** sFlow v5 has no authentication: any host
  that reaches the port can write a known device's agent address. Acceptance
  keeps out what is clearly not ours, never an attacker; restrict the port
  to the devices' addresses in the host firewall (README).

### Estimates, counters and deviations

- **Estimates are inferred** (`sflow-sample-scaling`): bytes are the sum of
  each sample's frame length times its own sampling rate, with the samples,
  the lowest and highest rate, the drops reported by the agent and the
  variance estimate `V = Σ N(N−1)L²`; the error at 95 % is `1.96·√V / bytes`.
  Inbound traffic of an interface comes from samples whose input is that
  interface, outbound from those whose output is.
- **Counter samples are observed**: the device's own interface counters,
  pushed instead of polled. One per interface and interval is kept, the
  last one; rates between two of them follow the polling rule for 64-bit
  counters, and a decrease is a gap (`counter_decrease`).
- **Aggregates only.** Per agent and interval: interfaces, and the top N
  senders, receivers and protocols with the rest in `other`. Raw headers,
  MAC addresses of sampled frames and datagram bytes are never stored.
- **Deviations** (`sflow-mean-deviation`) are computed when reading: a key
  whose bytes in an interval exceed the factor times its mean over the
  previous intervals in which it appeared, with minimum samples and baseline.
  A key over the factor without enough data is listed apart as insufficient.

### sFlow validation

The decoder, estimates, aggregates and deviations are checked with the
synthetic generator of the lab (`lab/sflow/generate.py`), whose every number
is known. One real capture of about 10 minutes, taken by the author and kept
outside the repository, is checked by the author with this procedure, and
only aggregated results go to the report:

1. Start a stack under its own Compose project, with the receiver on
   loopback, a free port and `NETSCANNER_SFLOW_INTERVAL=60`.
2. From it, discover the devices that exported the capture.
3. Run `scripts/flow_census.py` on the capture: counts per protocol, version
   and sample type.
4. Replay it with `scripts/flow_replay.py --target 127.0.0.1:PORT` at the
   original speed, and wait one interval.
5. Read the receiver status (accepted, and drops per reason): the
   `unknown_agent` count checks S4.
6. Run `python -m netscanner.sflow.coherence` in the stack's `sflow`
   container: relative error of the estimates against the counter increases,
   with the expected bound for the sampling rate, per numbered interface.
7. Remove the stack with `docker compose -p <project> down -v`.

What it cannot show: other vendors or firmware, long periods, and the
usefulness of the deviation parameters on real traffic.

### How it is tested

Decoder tests with valid, truncated (at every byte) and mutated datagrams;
acceptance per reason, with agents from one rewritten source address;
aggregation with exact values of the generator's pattern; the service with
real UDP sockets on a range of two ports, the database down and back; the
traffic routes, their ranges and their sessions; the census, replay and
coherence tools with synthetic pcaps; the web page with uPlot mocked; and the
stack test with the lab generator through the web port.

### Hypotheses to verify on real devices

| Id | Hypothesis | How it will be verified |
|----|------------|-------------------------|
| S1 | Factor 3 over a baseline of 12 intervals finds real spikes without flooding the list | Deviations over some days of real traffic, reviewed with the administrators |
| S2 | 30 samples are enough at the sampling rates in use | Error bounds of the coherence check per sampling rate |
| S3 | On the evaluation server the UDP source address reaches the container unchanged | Compare the recorded source address with the agent address of accepted devices |
| S4 | A real agent announces an address that discovery stores for its device | The `unknown_agent` count of the receiver status after a replay or real reception |

### NetFlow v5

`add-netflow-v5-input` feeds NetFlow v5 to the same analysis. sFlow is
unchanged: a baseline recorded before the change, of stored rows, API
responses and coherence output, is compared on every test run.

- **One flow record model.** sFlow samples and NetFlow records become common
  flow records with a basis: `sampled` (scaled by a sampling rate, inferred),
  `counted` (the exporter's own counts of a flow inside one interval,
  observed) or `apportioned` (the part of a counted flow that crosses interval
  boundaries, inferred). A value read over several parts is observed only when
  every part is counted, and shows its observed share otherwise. The two
  sources are never added together: a device that sends both appears once
  per source.
- **Decoding.** A 24-byte header and `count` records of 48 bytes; a count of 0
  or above 30, or a length that is not exactly `24 + 48 × count`, makes the
  whole datagram malformed. Next hop, AS numbers, masks, TCP flags and ToS are
  never kept.
- **Which device a datagram belongs to.** NetFlow v5 names no exporter, and
  Docker Desktop rewrites the source address. `NETSCANNER_NETFLOW_EXPORTERS`
  assigns each listen port to an address the inventory holds for the
  exporter, resolved like an sFlow agent address (`netflow-port-assignment`).
  Only on a port without an assignment, and only when enabled, the source
  address is used if it belongs to exactly one in-scope device and is neither
  a default gateway of the container nor an untrusted source
  (`netflow-source-address`). Both are inferred, with the port, the address and
  the inventory row as evidence, stored on the reception record apart from the
  origin of the values. sFlow on a port assigned to another device keeps its
  agent attribution, and the mismatch is counted per port.
- **Sampling** comes from each datagram's header: an interval of 0 or 1 means
  the exporter's own counts; 2 or more scales the records, with the variance
  term `N(N−1)·octets²/packets` (every packet at the flow's mean length).
- **Flow time.** `first` and `last` are placed with `sys_uptime` against the
  receive time, never the exporter's clock, whose offset is only shown. A flow
  that crosses interval boundaries is spread in proportion to time, in integer
  milliseconds, the parts adding up exactly; a late part is a row of the newer
  reception pointing to the earlier interval, so stored rows are never
  rewritten. An interval stays provisional until the active timeout and one
  interval have passed; deviations and the coherence check skip it.
- **Lost flows** come from `flow_sequence` per device, port, engine type and
  id; a late datagram takes back the loss of its gap, and a jump or an uptime
  more than 60 s lower is a restart.
- **Coherence with SNMP polling.** `python -m netscanner.sflow.coherence
  --source netflow --counters snmp` compares the NetFlow bytes of each final
  interval with the octet increase integrated from the polling rates of the
  same interface, printing the relative error, the error with 18 bytes per
  packet of Layer 2 overhead and, for sampled values, the 95 % bound, with
  numbered devices, interfaces and intervals only. On a firewall NetFlow is
  expected a little below the counters (its own traffic, denied packets,
  non-IP frames); the interpretation is in the command's documentation.
- **Validation.** The NetFlow generator of the lab (`lab/sflow/netflow.py`)
  checks every number. A real capture is checked by the author as for sFlow,
  one exporter per capture, replayed to the port assigned to it; the census
  prints the sampling modes and intervals and the lost flows (NF1, NF3). The
  comparison with SNMP needs the same interfaces polled over the same period,
  so it is run on a live export.

| Id | Hypothesis | How it will be verified |
|----|------------|-------------------------|
| NF1 | The Juniper firewall's header carries the sampling it applies | Census of sampling modes and intervals against the exporter's configuration; a ratio near 1/N in the coherence check refutes it |
| NF2 | The Juniper firewall fills `input` and `output` with its SNMP `ifIndex` | Share of NetFlow interface rows not in the inventory; coherence rows for polled interfaces |
| NF3 | `flow_sequence` counts exported flows per engine, restarts only with the export process, and one process writes each (exporter, port, engine) key | Lost flows of the census equal those of the receiver after a clean replay; the sequence diagnostic concludes `single_sequence_per_record` with `conclusive` evidence |
| NF4 | Flows respect the timeouts and agree with `sys_uptime` | `flow_time_invalid` and `flow_span_exceeded` near 0, stable clock offset |
| NF5 | On the evaluation host the source is rewritten, so port assignment is the usable method | Receiver status after a replay or live export |
| NF6 | Several export processes of one device write the same engine values to the same collector port, each with its own sequence | An `interleaved_by_source_port` conclusion with `conclusive` evidence makes it plausible; confirming it needs the exporter's configuration. Chains alone never confirm it |

#### NetFlow v5 sequence diagnostic

`scripts/flow_census.py` ends with a `netflow/5 sequence` section
(`add-netflow-sequence-census`) that explains the `flow_sequence` of each
sequence flow (exporter address, collector port, engine type and id, per
file) with ten models and gives a conclusion with an evidence level, under
experimental criteria printed at its start. The README describes the output.

**Procedure with a real capture.** The author runs it outside the
repository; no result of a real capture enters it, only the conclusion.

1. Capture with tcpdump to a classic pcap (`-w`, not pcapng), filtered at
   capture time by the exporter. When tcpdump stops, note its "packets
   dropped by kernel" count by hand: the census cannot see capture loss, and
   `real_or_capture` cannot tell it apart.
2. Run `python scripts/flow_census.py FILE` and, for the subsequences,
   `python scripts/flow_census.py --detail FILE`, saving the output outside
   the repository.
3. Compare the existing lines (`netflow/5 lost_flows` and the rest) with the
   receiver after a clean replay: the first check of NF3.
4. Read the sequence section: `single_sequence_per_record` with `conclusive`
   evidence supports NF3; `single_sequence_per_datagram` refutes the
   per-flow count; an `interleaved_by_*` conclusion refutes the single writer
   (NF6); anything `insufficient` leaves both open. Only that section is
   shared.

**The D14 discrepancy.** The archived `add-netflow-v5-input` D14 text says
that the census tracks sequences "per source address and engine". The code
of its existing lines keys them by engine type and id only, across all files,
which is what the receiver counts after the capture is replayed to one port.
The discrepancy is documented here and not corrected: the existing lines must
keep matching the receiver. The sequence diagnostic keys flows by exporter
address, collector port and engine, per file.

**Known issue of the receiver (NF3-issue, pending analysis).** With an
exporter that advances per datagram, the receiver's rule counts the gaps
behind as out of order and gives their flows back, so out-of-order datagrams
can cancel real losses of the same interval. The receiver is unchanged; the
diagnostic's result on real captures decides whether it matters.

## Host location

`add-host-location` (RF-12 to RF-17, RF-22, RF-29, RF-30) finds where
end hosts are connected from the forwarding tables of the switches. The
complete design is in `openspec/changes/add-host-location/design.md` (D1 to
D17).

### What discovery reads

At the end of each device's collection, after the IP-MAC tables:

1. `BRIDGE-MIB::dot1dBasePortTable`. Empty or not available: the device is
   not a bridge (`not_bridge`) and nothing else is read. No answer or an
   error are recorded as such, never as "not a bridge".
2. `IF-MIB::ifStackTable` (`ifStackStatus` only), to translate logical units
   to physical ports.
3. `Q-BRIDGE-MIB::dot1qTpFdbTable`; if it is empty or not available,
   `BRIDGE-MIB::dot1dTpFdbTable`.
4. With Q-BRIDGE-MIB rows, `dot1qVlanFdbId` of
   `Q-BRIDGE-MIB::dot1qVlanCurrentTable` (TimeFilter 0 only), to turn
   filtering databases into VLANs.

Each device gets one forwarding-table attempt per run (`complete`,
`partial`, `no_response`, `skipped`, `error`, `not_available`, `not_bridge`).
A forwarding entry is a sighting **confirmed** only when the latest attempt
of its device is complete and read it; an entry kept from an earlier complete
walk while the latest one did not complete is present but **unconfirmed**.
Forwarding entries and their translations are observed data, with methods
`fdb-bridge-port-ifindex`, `fdb-ifstack-lower-layer` and the VLAN mapping.

### The `ifStackTable` translation

A bridge port may point to a logical unit (`ge-0/0/23.0`). Following the
single active lower layer of each interface gives the physical port
(`ge-0/0/23`), so that roles and locations use the port where cables and
LLDP are. An interface with several active lower layers is the port when its
`ifType` is `ieee8023adLag` (an aggregate, whose members are stored); any
other is an ambiguous branch. When the walk cannot be made the entry keeps
the bridge-port interface and a `stack_failure`
(`stack_table_unavailable`, `stack_incomplete`, `stack_branch_ambiguous`,
`lower_layer_unknown`, `stack_loop`), and the location gets the flag
`stack_unverified`.

### Port roles (inferred, `host-port-role`)

A port is `infrastructure` when it has at least one signal: an LLDP or CDP
neighbour that is a managed device, or that advertises router, bridge, WLAN
access point or repeater (not a phone with a PC port); a managed device that
reports this port as its neighbour; or a learned MAC address of another
managed device. On an aggregate, the signals of its members count too; with
no signal and members not established, the role is `unknown`. A port without
a known interface is `unknown`. Otherwise it is `access`.

### Location rules (inferred)

Only confirmed sightings classify a location:

| Confirmed sightings | Kind | Reason |
|---|---|---|
| one access port and no `unknown` port | `direct` | `single_access_port` |
| two or more access ports | `probable` | `multiple_access_ports` |
| only infrastructure ports | `probable` | `only_infrastructure_ports` |
| an `unknown` port and no single access port | `probable` | `port_unknown` |
| would be direct, but an unconfirmed sighting is on an access or unknown port | `probable` | `unconfirmed_alternative` |
| none, but unconfirmed sightings | `not_located` | `no_confirmed_sighting` |
| none (for example, known only from ARP) | `not_located` | `no_current_sighting` |

Flags: `unconfirmed_devices` (some switch did not complete its latest
attempt), `mixed_runs`, `stack_unverified` and `stale`. Every location has
its method and evidence (one snapshot per sighting, up to 64 inputs and
16 KiB, with what was left out counted), so it can still be explained after
the entries change. Nothing of this is stored: it is computed when reading,
from one consistent snapshot of the database, without SNMP queries.

### Load

- The forwarding tables are the last walks of a device, so a datagram budget
  that runs out skips them first, recorded as `skipped` or `partial` with
  `request_limit`.
- `NETSCANNER_FDB_MAX_ROWS` (50 000 by default) bounds each forwarding walk;
  a walk cut there is `partial` with `row_limit`, its rows are stored, its
  device appears in the run summary (`fdb_row_limits`), and its sightings are
  unconfirmed.
- The search and the device view compute the inventory in memory and log at
  INFO their duration and the number of hosts and ports processed, without
  any address (hypothesis HL5).

### Personal data and retention

What is stored about a host, what `NETSCANNER_HOST_RETENTION` deletes, the
personal data it does not delete (LLDP or CDP neighbours that are end hosts,
discovery candidates with `follow_ip_mac` enabled, traffic aggregates under
`NETSCANNER_SFLOW_RETENTION`, login attempts and sessions), and why no
address reaches logs or URLs are described in the README
([Personal data of end hosts](../README.md#personal-data-of-end-hosts)) and in
design D9 and D10.

- **Service logs.** Host routes take the address in a `POST` body; 422
  answers name the field and a code; internal errors are logged with their
  type, category and route; every SQLAlchemy engine has
  `hide_parameters=True` and its loggers stay at WARNING.
- **PostgreSQL log.** The `db` service runs with `log_statement=none`,
  `log_min_error_statement=panic` (the failing statement is not logged),
  `log_error_verbosity=terse` (no DETAIL, where key values of a unique
  violation appear, nor HINT, QUERY or CONTEXT),
  `log_parameter_max_length=0`, `log_parameter_max_length_on_error=0` and
  `log_min_duration_statement=-1`. Changing them recreates the `db` container
  on the next `docker compose up`; the data volume is kept.
- **Tested, not absolute.** Automated tests show that no host address
  reaches the logs or URLs in the cases they cover (see "How it is tested");
  they do not cover a reverse proxy or log collector of the operator,
  backups, or the browser and operating system, and a PostgreSQL primary
  message may quote an invalid input value. Vendor behaviour stays a set of
  hypotheses (HL1 to HL9) until checked on real devices.

### How it is tested

- Lab cases (`lab/README.md`): access ports, two candidates, hosts only on
  the uplink behind the logical unit `ge-0/0/23.0`, an aggregate `ae0` whose
  role comes from its member's LLDP signal, a switch with BRIDGE-MIB only
  (`lab-sw-02`) and one with empty forwarding tables (`lab-sw-03`).
- Scripted-agent tests for what snmpsim cannot produce: `not_available`
  tables, partial walks, row limits and stack failures.
- API tests that scan the logs for host addresses, also with database errors
  at DEBUG, and component tests of the page and the device section.
- The stack test searches a direct and a probable host through the web port,
  reads `lab-sw-02`'s table states, checks the PostgreSQL log settings and
  forces a unique violation on a documentation MAC address, and scans the
  logs of `api`, `collector`, `web` and `db` for the addresses used.

### Known limitations

- **Ports with many MAC addresses and no neighbour** (an unmanaged switch
  under a desk) are `access`: there is no sound threshold without real data.
  The device detail shows the number of hosts per port, so they can be seen.
- **Clients behind an unmanaged access point** are probable with
  `only_infrastructure_ports`: the access point's port is infrastructure.
- **Locations are as of the latest discovery run.** Forwarding entries age
  out in minutes on the switches, so a host idle at the time of the run is
  not seen. Periodic collection of the forwarding tables is later work.
- **The stack notice of the device view is per device**, from the state of
  `ifStackTable`; the host detail shows it per sighting. A notice per port
  is possible later work.
- In the lab, snmpsim answers `noSuchInstance` for tables it does not hold,
  so `not_available` appears as `empty` (HL9).

### Hypotheses to verify on real devices

HL1 to HL9 are listed, Pending, in [vendors/README.md](vendors/README.md).

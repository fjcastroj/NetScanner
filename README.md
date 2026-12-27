# NetScanner

NetScanner was developed as part of the Final Degree Project (TFE) of the
Bachelor's Degree in Computer Engineering at the Universidad Internacional de
La Rioja (UNIR).

NetScanner is a self-hosted web application for SNMP-based discovery,
inventory, topology, end-host location and basic monitoring of enterprise
networks, plus traffic analysis with sFlow v5 and NetFlow v5. It records where every piece of data came from (which
device, MIB table or protocol), when it was obtained and whether it was
observed directly or inferred, so inferences are never presented as facts.
Nothing is installed on the monitored devices.

> **Status:** discovery and basic inventory, administrator authentication,
> the monitoring of selected interfaces, neighbours and topology, traffic
> analysis with sFlow and NetFlow v5, and the location of end hosts, tested
> against the simulated lab (see `openspec/`).

## Video tutorial

[NetScanner tutorial](https://youtu.be/jh4BvAb8fk8) (about 8 minutes, in
Spanish, subtitles only). It uses data from the simulated lab.

## Components

| Service     | What it does                                                    |
|-------------|-----------------------------------------------------------------|
| `web`       | React interface (Spanish and English) served by nginx; proxies `/api` |
| `api`       | FastAPI backend: settings, credential, runs, devices (`/api`)   |
| `collector` | SNMP collector: runs pending discovery runs and the polling cycles of the monitored interfaces |
| `sflow`     | sFlow v5 and NetFlow v5 receiver: accepts datagrams of inventoried devices and stores interval aggregates |
| `migrate`   | One-shot step that runs the database migrations                 |
| `db`        | PostgreSQL                                                      |

Code lives in `backend/` (Python package `netscanner`), `frontend/`,
`scripts/` (repository checks and the stack test) and `docs/`. Specifications
and design decisions are in `openspec/`. How every stored datum records its
origin is described in [docs/provenance.md](docs/provenance.md); scope
enforcement and credential handling in [docs/architecture.md](docs/architecture.md).

## Prerequisites

- [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker
  Engine with the Compose plugin) to run the stack.
- For development: Python 3.12+, [uv](https://docs.astral.sh/uv/) and
  Node.js 22.

## Quick start

```sh
cp .env.example .env
# Edit .env: replace every "change-me" with a strong random value, e.g.
#   python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up -d --build --wait
```

Create the administrator account once, from the server console. The
password is asked twice and never echoed; it is never accepted as a
command-line argument:

```sh
docker compose run --rm api python -m netscanner.admin create --username <name>
```

Then open <http://localhost:8080>, the official local address (Docker
listens on `127.0.0.1:8080`), and log in. To replace a lost password, which
also ends every open session:

```sh
docker compose run --rm api python -m netscanner.admin reset-password
```

For automation, `--password-stdin` reads the password once from standard
input instead.

Only the web interface is published, on `127.0.0.1:8080` by default
(`NETSCANNER_WEB_BIND`), and the sFlow UDP port, on `127.0.0.1:6343` by
default (see [Traffic analysis](#traffic-analysis-sflow-and-netflow-v5)). The services refuse to start while a required secret
is missing or still `change-me`. Data is kept in the `db-data` volume across
restarts; `docker compose down -v` deletes it.

## Web interface

The interface is in Spanish and English and follows the system's light or
dark mode. A side navigation, which collapses behind a "Menu" button on
narrow screens, leads to every section. A summary bar shows the device
count, the end-host count and the latest discovery run.

- **Browsers.** The supported browsers are Chrome and Edge 111+, Firefox
  114+ and Safari 16.4+. The build targets exactly these versions
  (`build.target` in `frontend/vite.config.ts`), and the stylesheet uses only
  CSS that all of them support.
- **Accessibility.** Every page can be used with the keyboard, with a
  visible focus ring. Colours meet WCAG 2.2 AA contrast in both modes,
  checked by a test. A status is never told by colour alone: it always has
  its word, and an icon or a line style. Wide tables scroll inside a named
  region that the keyboard can reach. Motion is turned off for users who
  ask for reduced motion, and forced-colours mode keeps marks and focus
  visible.

## Interface monitoring

Monitoring is switched on per interface in the device detail, and the
*Monitoring* page lists the selected interfaces with their latest in and out
rates, refreshed every 30 seconds. Only selected interfaces are polled, with
SNMP GET requests, so nothing is read from the rest of the network. Every
rate says whether it is observed or inferred, and why; how rates are
computed, the load per cycle and the known limits are in
[docs/architecture.md](docs/architecture.md#interface-polling).

| Setting | Default | What it sets |
|---------|---------|--------------|
| `NETSCANNER_MONITOR_INTERVAL` | `300` | Seconds between the starts of two polling cycles (60 to 3600) |
| `NETSCANNER_MONITOR_MAX_INTERFACES` | `100` | Interfaces that can be monitored at once (1 to 1000) |
| `NETSCANNER_MONITOR_MAX_VARBINDS` | `33` | Objects per GET request, `sysUpTime` included (9 to 60): 4 interfaces per request |
| `NETSCANNER_MONITOR_MAX_DATAGRAMS` | `2000` | SNMP datagrams per cycle, retries included (1 to 50000) |
| `NETSCANNER_MONITOR_RETENTION` | `P7D` | How long samples are kept, ISO 8601 (`P1D` to `P90D`) |

The defaults are lab values. Before polling a real network, size the
datagram budget for the actual selection (see the load table in
docs/architecture.md) and agree the interval, the number of interfaces and
the budget with the network administrators. Compose gives the same values to
`api` and `collector`; the lab override polls every 60 seconds.

## Traffic analysis (sFlow and NetFlow v5)

The `sflow` service receives sFlow v5 and NetFlow v5 from network devices and
the *Traffic* page shows, for a range, the usage of each interface, the top
senders, receivers and protocols, the deviations and the receiver status.
Every value says where it comes from (sFlow or NetFlow) and whether it is
observed or estimated:

- values computed from sampled packets (sFlow, or NetFlow with sampling) are
  estimates, with their samples, sampling rates and error on demand;
- NetFlow values the device counted itself, for flows that lie inside one
  interval, are observed; the parts of longer flows spread over intervals are
  estimated, and a value with both shows its observed share;
- interface counters pushed by sFlow devices are observed.

The two sources are never added together. How estimates, deviations,
acceptance and NetFlow attribution work is in
[docs/architecture.md](docs/architecture.md#traffic-analysis-sflow).

| Setting | Default | What it sets |
|---------|---------|--------------|
| `NETSCANNER_SFLOW_PORTS` | `6343` | UDP ports listened on and published: one port or one range of at most 8 (`6343-6344`), 1024 to 65535 |
| `NETSCANNER_SFLOW_BIND_ADDRESS` | `127.0.0.1` | Host address the ports are published on |
| `NETSCANNER_SFLOW_INTERVAL` | `300` | Seconds per aggregation interval (60 to 3600) |
| `NETSCANNER_SFLOW_TOP_N` | `20` | Senders, receivers and protocols kept per agent and interval (5 to 100) |
| `NETSCANNER_SFLOW_RETENTION` | `P7D` | How long traffic data is kept (`P1D` to `P90D`) |
| `NETSCANNER_SFLOW_MAX_DATAGRAM_BYTES`, `_MAX_RATE`, `_MAX_RATE_PER_AGENT` | `9216`, `5000`, `500` | Size and rate limits of the receiver |
| `NETSCANNER_SFLOW_DEVIATION_FACTOR`, `_BASELINE_INTERVALS`, `_MIN_BASELINE`, `_MIN_SAMPLES` | `3`, `12`, `6`, `30` | The deviation rule (hypotheses S1, S2), for both sources |
| `NETSCANNER_NETFLOW_PORTS` | `2055` | UDP ports for NetFlow v5, published on the same bind address; never a port of `NETSCANNER_SFLOW_PORTS` |
| `NETSCANNER_NETFLOW_EXPORTERS` | empty | Which device exports to which port: `PORT=ADDRESS` or `FIRST-LAST=ADDRESS`, comma separated |
| `NETSCANNER_NETFLOW_SOURCE_ATTRIBUTION` | `false` | Use the UDP source address on ports without an assignment, where it is preserved |
| `NETSCANNER_NETFLOW_UNTRUSTED_SOURCES` | empty | Addresses and ranges never used as a source |
| `NETSCANNER_NETFLOW_ACTIVE_TIMEOUT` | `1800` | The active timeout configured on the exporters, in seconds (60 to 3600): NetFlow intervals stay provisional this long |

At start-up `sflow` logs the address it listens on inside the container
(`0.0.0.0`) and its sFlow and NetFlow ports. The host address the ports are
published on is set by Compose from `NETSCANNER_SFLOW_BIND_ADDRESS` and is not
visible inside the container, so no service logs it.

Compose publishes `${NETSCANNER_SFLOW_BIND_ADDRESS}:${NETSCANNER_SFLOW_PORTS}`
and `${NETSCANNER_SFLOW_BIND_ADDRESS}:${NETSCANNER_NETFLOW_PORTS}` as UDP, the
same numbers inside, so one port or one contiguous range each. When sFlow
devices must send to host ports that are not contiguous, keep
`NETSCANNER_SFLOW_PORTS` at the port the service listens on and publish each
host port onto it with an override file next to the main one, for example
`docker-compose.sflow.yml`, used with
`-f docker-compose.yml -f docker-compose.sflow.yml`. `!override` replaces
every entry, so the NetFlow ports must be listed again, one to one:

```yaml
services:
  sflow:
    ports: !override
      - "192.0.2.5:6343:6343/udp"
      - "192.0.2.5:6400:6343/udp"
      - "192.0.2.5:2055:2055/udp"   # NetFlow: an assigned port is never remapped
```

Every entry must be UDP and end on a port the service listens on, and a NetFlow
port with an exporter assignment must be published with its own number and
from one host port only, because the port is what identifies the exporter. The
deployment test checks these rules on such an override too.

### Setting up with real devices

1. **In `.env`**, set the address and the ports the devices send to:

   ```sh
   NETSCANNER_SFLOW_BIND_ADDRESS=192.0.2.5   # the server's own address on the network
   NETSCANNER_SFLOW_PORTS=6343               # the port the devices are configured with
   ```

   The bind address must be the server's IP address on the network the
   devices reach, not `127.0.0.1`: on loopback no device can reach the port.
   Then `docker compose up -d` recreates `sflow` with the new ports.
2. **Allow the datagrams in the host firewall**, from the devices'
   addresses only, because sFlow has no authentication. On Windows, from an
   administrator PowerShell:

   ```powershell
   New-NetFirewallRule -DisplayName "NetScanner sFlow" -Direction Inbound `
     -Protocol UDP -LocalPort 6343 -RemoteAddress 192.0.2.21,192.0.2.22 `
     -Action Allow -Profile Domain,Private
   ```

   Windows lets a datagram in when any allow rule matches, and Docker
   Desktop installs allow rules of its own for its backend process. Check
   them with `Get-NetFirewallRule -DisplayName "*docker*" | Get-NetFirewallPortFilter`
   and the profile in use with `Get-NetConnectionProfile`. If they allow any
   remote address, the restriction above has no effect until they are
   narrowed too. On Linux, use the distribution's firewall (`nft`, `ufw`)
   with the same rule.
3. **Configure the devices** to send sFlow v5 to that address and port.
   Their agent address must be one the inventory holds for them: the
   management address or an address of their own address table, which
   discovery stores (hypothesis S4). Run a discovery of them first.
4. **Check the receiver status** on the *Traffic* page, or at
   `/api/traffic/status?from=…&to=…`. Accepted datagrams are listed per
   device and agent address. Dropped datagrams are counted by reason:

   | Reason | What to check |
   |--------|---------------|
   | `unknown_agent` | The agent address is not one the inventory holds for a device: run a discovery, or check which address the device uses as agent |
   | `ambiguous_agent` | Two devices reported that address in the same discovery run |
   | `out_of_scope` | The device's management address is outside the allowed ranges, or excluded |
   | `other_protocol` | The device sends NetFlow, IPFIX or another sFlow version, shown per protocol |
   | `malformed`, `too_large`, `rate_limited` | Broken datagrams, datagrams over the size limit, or more than the rate limits |

   With nothing accepted and nothing dropped, no datagram reaches the
   service: check the bind address, the port, the host firewall and the
   devices' configuration. On Docker Desktop the UDP source address is
   rewritten, so only the agent address identifies a device.

#### NetFlow v5

A NetFlow v5 datagram names no exporter, and Docker Desktop rewrites its
source address, so each exporter gets a UDP port of its own and `.env` says
which device sends to which port.

1. **In `.env`**, with the same bind address as above:

   ```sh
   NETSCANNER_NETFLOW_PORTS=2055-2056              # one port per exporter
   NETSCANNER_NETFLOW_EXPORTERS=2055=192.0.2.21,2056=192.0.2.22
   NETSCANNER_NETFLOW_ACTIVE_TIMEOUT=60            # what the exporters use
   ```

   Each address is the exporter's management address, or any address the
   inventory holds for it: the device must have been discovered, and be inside
   the allowed ranges. Names are not accepted. Then `docker compose up -d`.
2. **Migrating from an earlier version.** Before this change NetFlow v5 was
   dropped on any port as `other_protocol`. If a port in
   `NETSCANNER_SFLOW_PORTS` receives NetFlow, move it to
   `NETSCANNER_NETFLOW_PORTS` and add the exporter to
   `NETSCANNER_NETFLOW_EXPORTERS`. A port in both settings stops every service
   at start-up with an error that names both variables and the port. Left only
   in `NETSCANNER_SFLOW_PORTS`, the port keeps receiving sFlow, and its NetFlow
   is dropped as `unknown_exporter` until it is assigned.
3. **Allow each exporter in the host firewall**, from its address to its port
   only, as for sFlow (`New-NetFirewallRule … -LocalPort 2055 -RemoteAddress
   192.0.2.21`), because NetFlow has no authentication either.
4. **Configure each exporter** to send NetFlow v5 to the server's address and
   its own port. An active timeout of 60 s keeps the intervals close to what
   happened and short of provisional: long flows are spread over the intervals
   they cover, and estimated. `NETSCANNER_NETFLOW_SOURCE_ATTRIBUTION=true` may
   identify exporters by their source address instead, on ports without an
   assignment, but only where the source address reaches the container
   unchanged (Docker Engine on Linux); behind Docker Desktop it is always the
   gateway's and is never used.
5. **Check the receiver status.** Each assignment shows how it resolves now:
   `resolved` (with the device), `unknown` (no device holds the address),
   `ambiguous` or `out_of_scope`. NetFlow drops are listed per port:

   | Reason | What to check |
   |--------|---------------|
   | `unknown_exporter` | The port has no assignment, or its address resolves to no device |
   | `out_of_scope` | The assigned device's management address is outside the allowed ranges |
   | `malformed` | The datagram's record count does not match its length |

   It also shows, per exporter, the lost flows (from the sequence numbers), the
   out-of-order datagrams, the restarts and the exporter's clock offset, and
   the sFlow datagrams that arrived on a port assigned to another device.
6. **To check NetFlow against the interface counters**, monitor in polling
   (*Interface monitoring* above) the same interfaces of the exporter, for the
   same period, then run in the `sflow` container
   `python -m netscanner.sflow.coherence --source netflow --counters snmp`.
   It compares, per interface and final interval, the NetFlow bytes with the
   polled octet increase, printing only relative errors and numbered devices,
   interfaces and intervals. On a firewall NetFlow is expected a little below
   the counters: it exports what passes through its flow table, not its own
   traffic, denied packets or non-IP frames, and NetFlow v5 counts Layer 3
   bytes (the `l2_error` column adds 18 bytes per packet). A large negative
   error on one interface points to encapsulation or partial export; a ratio
   stable near 1/N suggests the exporter samples while its header says it does
   not (hypothesis NF1). The hypotheses NF1 to NF6 and how to check them are in
   [docs/vendors/README.md](docs/vendors/README.md#hypotheses).

### Tools for a capture

Three read-only tools help to check real sFlow and NetFlow without anyone
reading its content (docs/architecture.md, sFlow validation):

- `python scripts/flow_census.py [--detail] FILE…` counts the datagrams of
  classic pcap files per protocol and version, the sFlow v5 samples per type,
  and the NetFlow v5 records, malformed datagrams, lost flows and sampling
  modes and intervals. After those lines it prints the NetFlow v5 sequence
  diagnostic (below);
- `python scripts/flow_replay.py --target 127.0.0.1:PORT FILE…` replays their
  UDP payloads to a loopback port with the original timing. For NetFlow,
  replay to the port assigned to the exporter, one exporter per capture
  (filter by its address when capturing): every datagram replayed to a port is
  attributed to that port's device;
- `python -m netscanner.sflow.coherence` (in the `sflow` container) compares
  the sFlow estimates with the counter samples, and with
  `--source netflow --counters snmp` the NetFlow bytes with the polled
  counters, with neutral labels only.

The first two print counts only and need nothing beyond the Python standard
library.

#### NetFlow v5 sequence diagnostic

`flow_census.py` ends with a section of lines prefixed `netflow/5 sequence`
(`add-netflow-sequence-census`, hypotheses NF3 and NF6). The lines before it
are unchanged.

- **Flows.** In each file, a sequence flow is one exporter address, collector
  port and engine type and id. Flows are numbered by order of appearance; no
  address, port, engine or sampling value is printed. At most 1024 flows per
  file are analysed; datagrams of further flows are counted in the file
  totals (`flow_limit_reached`, `untracked_datagrams`, `untracked_records`),
  and the conclusions then speak only about the analysed flows.
- **Counts per flow.** Datagrams and records, the receiver's current rule
  (its net loss, printed at least 0), the distribution of sequence gaps, and
  anomalies: duplicates (same sequence, content and source port),
  identical datagrams from another source port, reused sequences, late
  datagrams, `sys_uptime` decreases and wraps, restarts and ambiguous jumps.
  Duplicates and reused sequences are detected within a window of the last
  1024 datagrams of each flow.
- **Models.** Ten explanations per flow: the sequence advances per record or
  per datagram, with no separation, by UDP source port, by sampling mode, by
  sampling interval, or in reconstructed chains. Each model line gives its
  subsequences, its losses in its own unit, `coverage_bp` (received units
  per 10 000 of received plus lost), `unexplained_bp` and whether it fits.
  The chains lines are labelled `heuristic`: a fit only says that the data
  are compatible with interleaving.
- **Conclusion.** One of `too_few_datagrams`, `no_explanation_fits`,
  `several_explanations_fit`, `compatible_with_interleaving`,
  `gap_limit_reached`, `single_sequence_per_record`,
  `single_sequence_per_datagram`, `interleaved_by_source_port`,
  `interleaved_by_sampling_mode` or `interleaved_by_sampling_interval`, with
  `evidence` (`conclusive` or `insufficient`) and `loss_cause` (`none`,
  `real_or_capture` or `undetermined`). Losses never choose between models.
- **Experimental criteria.** Coverage of at least 9500 bp, at most 1 %
  unexplained transitions, at least 3 datagrams per subsequence, 2
  alternations in each direction for interleaving, 20 datagrams per flow, 64
  gap ranges per subsequence and 32 detailed flows per file. They are printed
  at the start of the section and are judgement calls, to be revised only
  after real runs.
- **What the codes mean.** Conclusions are about the capture, not facts
  about the device, until checked against its configuration. `conclusive`
  means that one explanation meets the experimental criteria, not that it
  demonstrates how the exporter works inside. `loss_cause: none` means that
  the selected model finds no gaps, not that nothing was lost;
  `real_or_capture` cannot tell network, exporter and capturing-host losses
  apart.
- **`--detail`** adds the current rule's counters, per model the reasons for
  a fit or not, the transition counts and per subsequence (up to 8, the rest
  as `other`) datagrams, records, losses and `loss_bp`.
- **Sharing.** Only the `netflow/5 sequence` section is meant to be shared;
  the census lines before it are kept as they are. Errors name files by
  position only; an internal error prints `internal error` and exits with 3.
- **On Windows with application control**, where a local Python cannot run,
  run the census in an ephemeral container with no network, as uid 1001, with
  the `scripts` folder and the captures folder mounted read-only, and write
  the output outside the repository with `Out-File -Encoding utf8`
  (PowerShell; adapt the two host paths and the file name):

  ```powershell
  $out = "$env:USERPROFILE\nf3-diagnostico"
  New-Item -ItemType Directory -Force $out | Out-Null
  docker run --rm --network none --user 1001 -e PYTHONDONTWRITEBYTECODE=1 `
    -v "C:\path\to\NetScanner\scripts:/scripts:ro" `
    -v "C:\path\to\captures:/captures:ro" `
    python:3.12-slim python /scripts/flow_census.py --detail /captures/capture.pcap |
    Out-File -Encoding utf8 "$out\detail.txt"
  ```

  Drop `--detail` for the compact output. Then keep only the section to
  share: `Select-String -Path "$out\detail.txt" -Pattern '^netflow/5 sequence '
  | ForEach-Object Line | Out-File -Encoding utf8 "$out\detail-section.txt"`. The chart of the *Traffic* page is drawn with
[uPlot](https://github.com/leeoniya/uPlot) 1.6.32 (MIT), loaded by that page
only.

## End hosts

The *End hosts* page finds where an end host (a computer, a phone, a printer)
is connected, from the forwarding tables (`dot1qTpFdbTable` or
`dot1dTpFdbTable`) and the IP-MAC (ARP) tables read during discovery runs.
Search one exact IP or MAC address, or list every host. Each location is
**direct** (learned on a single access port), **probable** (several
candidate ports, or only ports towards other network devices) or **not
located** (known only from ARP tables, or seen only by switches whose latest
query did not complete). A location is always marked *inferred*; the
addresses and forwarding entries it comes from are *observed*. The detail
shows the reason in words, the sightings with their port role and signals,
the unconfirmed sightings apart and the history. The device detail lists the
hosts seen on each port. Locations are as of the latest discovery run: there
is no periodic collection of the forwarding tables yet. How locations,
roles and the `ifStackTable` translation work, the load and the known
limitations are in [docs/architecture.md](docs/architecture.md#host-location).

| Setting | Default | What it sets |
|---------|---------|--------------|
| `NETSCANNER_FDB_MAX_ROWS` | `50000` | Rows read per forwarding table and device (100 to 1 000 000, not above `NETSCANNER_SNMP_MAX_ROWS`); a table cut there is partial and its hosts unconfirmed |
| `NETSCANNER_HOST_RETENTION` | `P30D` | How long end-host data is kept after it was last seen, ISO 8601 (greater than `NETSCANNER_STALE_AFTER`, up to `P365D`) |

The retention period of P30D is a default to be confirmed with the
organisation. Compose gives both settings to `api` and `collector`.

### Personal data of end hosts

MAC and IP addresses of end hosts can identify people. NetScanner keeps only
what locating them needs.

- **What is stored about a host:** its MAC address; its IP addresses; the
  VLAN, filtering database, bridge port, interface and port where it was
  seen; and their provenance (source device, MIB table, queries, first and
  last seen, presence). The evidence of an inference holds snapshots of those
  same values and of the port signals, and the translation failures. Nothing
  else: no name, no vendor, no traffic. Locations, roles and the host
  inventory are computed when reading and not stored, except inside
  evaluation snapshots.
- **What `NETSCANNER_HOST_RETENTION` deletes** (once an hour in the
  collector, and at the start of every discovery run), by the time since the
  entry was last seen: forwarding entries, and IP-MAC entries of type
  `dynamic`, `static` or `other`, whose MAC address is not one of a managed
  device. In evaluation snapshots of runs started before the limit it
  removes only the end-host parts (forwarding entries, host locations,
  end-host IP-MAC entries and the discovery candidates taken from them); the
  rest of the snapshot stays. With the job running, no end-host address in
  those tables is kept more than the retention plus one hour after it was
  last seen. Measure location accuracy within the retention, or set a longer
  one for the evaluation. It never deletes IP-MAC entries of type `local`
  (the devices' own addresses), entries holding a managed device's MAC
  address, or devices, interfaces, runs and queries.
- **Personal data that `NETSCANNER_HOST_RETENTION` does not delete.** Not
  every personal datum follows it:
  - end hosts that speak LLDP or CDP (an IP phone, a computer with an LLDP
    agent) are kept as neighbours, with their chassis MAC address,
    management addresses and name, like the rest of the inventory;
  - with `follow_ip_mac` enabled, the addresses of IP-MAC entries that were
    tried as discovery candidates stay in the run history
    (`run_devices`, `snmp_queries`) without limit. `follow_ip_mac` is
    disabled by default and must stay disabled during the evaluation;
  - traffic top senders and receivers (`traffic_top_aggregates`) follow
    `NETSCANNER_SFLOW_RETENTION` (7 days by default);
  - the administrator's client address is kept one day in login attempts,
    and in a session until it expires or is closed.
- **Not in logs or URLs.** Searches and details are `POST` requests with the
  address in the body, so access logs never record it; the services log no
  host address, a validation error names the field and never the value, and
  internal errors are logged with their type, category and route only. PostgreSQL is started
  with `log_statement=none`, `log_min_error_statement=panic`,
  `log_error_verbosity=terse`, `log_parameter_max_length=0`,
  `log_parameter_max_length_on_error=0` and `log_min_duration_statement=-1`:
  no statement or parameter is logged, and an error is logged without its
  DETAIL, where PostgreSQL puts key values. The web page keeps the search in
  its own state, not in the URL, the browser history or browser storage,
  and the search box has autocomplete and spelling turned off.
- **What is verified, and how far.**
  - *Checked by automated tests, in the cases tested:* a lab discovery and
    every host route, database and driver errors holding documentation
    addresses at DEBUG, through the test client and a real uvicorn server,
    leave no host address in the logs; the stack test finds none of the host
    addresses it used in the logs of `api`, `collector`, `web` and `db`, and
    a forced unique violation logs no key value; component tests find the
    query and the detail in no URL, history state or browser storage (also
    checked with a browser on the lab stack during the review).
  - *Not an absolute guarantee:* paths that no test covers, a reverse proxy
    or log collector configured by the operator, database backups, and the
    browser, its extensions or the operating system, which may keep what is
    typed or shown. A PostgreSQL error's primary message may still quote a
    value in rare cases (an invalid input value, for example), which the
    services never send for host data.
  - *Hypotheses still to verify on real devices:* how vendors implement the
    forwarding, stack and ARP tables (HL1 to HL9), listed as Pending in
    [docs/vendors/README.md](docs/vendors/README.md).

## Security and exposure

- **One local administrator.** Every route under `/api` needs a session
  except health, status, login and logout. Sessions are kept on the server and
  end after 8 hours without use, 24 hours after login, on logout or on a
  password reset (`NETSCANNER_SESSION_IDLE`, `NETSCANNER_SESSION_MAX_AGE`).
- **The session cookie is `Secure` by default**
  (`NETSCANNER_SESSION_COOKIE_SECURE=true`), so it is not sent over plain HTTP
  from another machine. Current Chromium and Firefox keep a `Secure` cookie on
  `http://localhost`; Safari does not. `NETSCANNER_SESSION_COOKIE_SECURE=false`
  is accepted only while `NETSCANNER_WEB_BIND` is a loopback address
  (`127.0.0.1:<port>` or `[::1]:<port>`); otherwise the API refuses to start.
  This check prevents a configuration mistake; it cannot see a hand-edited
  `ports:` in the Compose file.
- **Beyond the local machine, use a reverse proxy with TLS** in front of the
  `web` service. NetScanner does not terminate TLS. Set
  `NETSCANNER_PUBLIC_ORIGIN` to the origin the browser uses, for example
  `https://netscanner.example`, so that the cross-site check accepts it.
  Without it, only `http://localhost:<port>` and `http://127.0.0.1:<port>`
  are accepted. Behind such a proxy every client shares one login-attempt
  window, because the API sees the proxy's address.
- **sFlow and NetFlow have no authentication.** The receiver accepts sFlow
  datagrams whose agent address belongs to an inventoried device in scope,
  and NetFlow datagrams on a port assigned to such a device, but any host
  that reaches the port can write such an address or send to that port. Keep
  the ports on loopback until devices send to them, then allow only each
  device's address to its own port in the host firewall
  ([setting up with real devices](#setting-up-with-real-devices)).
- **Lab mode has ended.** Until administrator authentication existed, the
  API had no login, so NetScanner ran in *lab mode*: it accepted only the lab
  range 10.99.0.0/24 and loopback as allowed ranges, and every screen showed a
  lab mode notice. That guard was removed by `add-admin-authentication`,
  because every administrative route now requires a session, and a test that
  enumerates every route proves it. Real ranges can be saved by the logged-in
  administrator; every other scope rule (deny by default, exclusions, special
  addresses, scope frozen per run, enforcement below every SNMP use) is
  unchanged. See [docs/architecture.md](docs/architecture.md).

## Development

Backend:

```sh
cd backend
uv sync
uv run ruff check .. && uv run ruff format --check ..
uv run pytest                 # database tests are skipped without a server
uv run pytest ../scripts/tests
```

The database tests run when a PostgreSQL server is given through
`NETSCANNER_TEST_DB_HOST`, `NETSCANNER_TEST_DB_PORT`, `NETSCANNER_TEST_DB_NAME`,
`NETSCANNER_TEST_DB_USER` and `NETSCANNER_TEST_DB_PASSWORD`, for example a
throwaway container:

```sh
docker run -d --rm --name netscanner-test-db -p 127.0.0.1:55432:5432 \
  -e POSTGRES_USER=netscanner -e POSTGRES_DB=netscanner \
  -e POSTGRES_PASSWORD=<random> postgres:17-alpine
```

The SNMP client tests start the lab simulator from its own pinned tools
(`uv` downloads them on first use) and are skipped without it, unless
`NETSCANNER_TEST_REQUIRE_LAB=1` (set in CI). The lab itself, with one agent
per device on 10.99.0.0/24, is described in [lab/README.md](lab/README.md).

Frontend:

```sh
cd frontend
npm ci
npm run lint && npm test && npm run build
npm run dev                   # proxies /api to http://127.0.0.1:8000
```

### Stack test

Builds and runs the whole stack together with the SNMP lab
(`docker-compose.lab.yml`), with throwaway secrets, its own Compose project
name and a free host port. It checks health, exposure, non-root containers,
recovery after a database outage and data persistence. Then, through the web
port, it checks that the protected routes answer 401, creates the
administrator with `--password-stdin`, logs in, checks the cross-site
protection, discovers the lab until the run completes and the four lab
devices are listed, and reads the six LLDP neighbours of `lab-sw-01`, of
which `srx-01`, `lab-sw-02` and `lab-sw-03` are linked to the inventory, and
the topology: four managed nodes, the confirmed link between `lab-sw-01` and
`lab-sw-03`, and the group of four phones. It checks the end hosts: an IP search of a
`lab-sw-01` host gives a direct location on `ge-0/0/1`, a host learned only
on the uplink is probable on `ge-0/0/23` after the `ifStackTable`
translation, and `lab-sw-02`'s forwarding tables read `dot1qTpFdbTable` as
empty and `dot1dTpFdbTable` as answered. It checks that `api` and `collector` get the same
polling settings from Compose, monitors two interfaces of `lab-sw-01` and one
of `lab-sw-02`, waits for two samples of each, and checks an observed rate
above zero for `lab-sw-01` and an inferred, unreliable rate without
`above_speed` for `lab-sw-02`. With a free UDP port for `sflow`, it checks
that `sflow` publishes only that port and that stopping it leaves health at
200, and after the discovery reads the synthetic sFlow of `lab-sflow`: the
inbound estimate of `lab-sw-01`, an observed counter-sample rate, the top
sender of the pattern and the datagrams accepted from its agent. With a free
UDP port for NetFlow too, it checks that `sflow` publishes both ports and reads
the synthetic NetFlow of `lab-netflow`: the NetFlow usage of `srx-01` with
counted parts marked observed, its attribution by the assigned port and, for
the probe stream on the sFlow port, by its source address, the assignment
resolved to `srx-01`, the lost flows of the withheld datagrams, and the sFlow
of `lab-sw-01` still there. It then checks that none of the host addresses
used appears in the logs of `api`, `collector`, `web` and `db`, that
PostgreSQL runs with the log settings below, and that a forced unique
violation leaves no key value in its log. Then it logs out and checks the routes answer 401
again. It removes everything at the end:

```sh
python scripts/stack_test.py
```

### Repository checks

The repository will be public and NetScanner is tested on a real network, so
no confidential data may ever be committed. Read
[docs/confidentiality.md](docs/confidentiality.md) first, then install the
hooks once:

```sh
pip install pre-commit        # or: uv tool install pre-commit
pre-commit install
```

The hooks run the confidentiality check, the licence header check, gitleaks
and Ruff on every commit. Never bypass them with `--no-verify`. CI runs the
same checks plus all test suites, the stack test and
`openspec validate --all --strict`.

### Commits from a Linux container

On a Windows workstation where a local Python cannot run, commit from an
ephemeral `python:3.12-slim` container. The repository is mounted at `/repo`,
and the pre-commit cache is a folder outside the repository, so the hook
environments are built only once (gitleaks is compiled the first time). Do not
create named Docker volumes. Network access is needed only to install git,
pre-commit and the hook environments (PowerShell; adapt the two host paths):

```powershell
New-Item -ItemType Directory -Force C:\path\to\.precommit-cache | Out-Null
docker run --rm `
  -v "C:\path\to\NetScanner:/repo" `
  -v "C:\path\to\.precommit-cache:/root/.cache/pre-commit" `
  -w /repo python:3.12-slim sh -c '
    apt-get update -qq && apt-get install -y -qq git &&
    pip install -q pre-commit &&
    git config --global --add safe.directory /repo &&
    git add <paths> && git commit -m "<message>"'
```

- The identity is the repository's own (`git config --local`); do not pass
  another one with `-c` or environment variables.
- The installed hook (`.git/hooks/pre-commit`) falls back to the `pre-commit`
  on the `PATH` when it cannot find the Windows Python it was installed with,
  so the hooks run inside the container. Check that the confidentiality check,
  the licence header check, gitleaks and Ruff appear in the output and pass.
  Ruff reports `(no files to check) Skipped` when no Python file is staged.
- Change no repository setting (`core.filemode`, `core.autocrlf`,
  `core.worktree`, `core.hooksPath`), and compare `git config --local --list`
  before and after.
- The hook must have LF line endings and start with `#!/usr/bin/env bash`.
  After `pre-commit install` from Windows, `cannot exec
  '.git/hooks/pre-commit'` or `Syntax error: "(" unexpected` means it has CR
  characters or an extra `#!/bin/sh` first line: remove both
  (`sed -i 's/\r$//; 1{/^#!\/bin\/sh$/d}' .git/hooks/pre-commit`).

## Licence

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

Third-party code is not copied into the repository: dependencies are
declared and installed by the package managers. The topology map uses
[Cytoscape.js](https://js.cytoscape.org/) 3.35.0, MIT licence, pinned
exactly in `frontend/package.json` (decision in `openspec/config.yaml`).
Every source file carries an SPDX header with the authorship statement.

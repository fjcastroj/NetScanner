# NetScanner

NetScanner was developed as part of the Final Degree Project (TFE) of the
Bachelor's Degree in Computer Engineering at the Universidad Internacional de
La Rioja (UNIR).

NetScanner is a self-hosted web application for SNMP-based discovery,
inventory, topology and basic monitoring of enterprise networks, plus traffic
analysis with sFlow v5. It records where every piece of data came from (which
device, MIB table or protocol), when it was obtained and whether it was
observed directly or inferred, so inferences are never presented as facts.
Nothing is installed on the monitored devices.

> **Status:** discovery and basic inventory, administrator authentication
> and the monitoring of selected interfaces, tested against the simulated
> lab. Topology and sFlow come in later changes (see `openspec/`).

## Components

| Service     | What it does                                                    |
|-------------|-----------------------------------------------------------------|
| `web`       | React interface (Spanish and English) served by nginx; proxies `/api` |
| `api`       | FastAPI backend: settings, credential, runs, devices (`/api`)   |
| `collector` | SNMP collector: runs pending discovery runs and the polling cycles of the monitored interfaces |
| `sflow`     | sFlow v5 receiver: accepts datagrams of inventoried devices and stores interval aggregates |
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
default (see [Traffic analysis](#traffic-analysis-sflow)). The services refuse to start while a required secret
is missing or still `change-me`. Data is kept in the `db-data` volume across
restarts; `docker compose down -v` deletes it.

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

## Traffic analysis (sFlow)

The `sflow` service receives sFlow v5 from network devices and the *Traffic*
page shows, for a range, the usage of each interface, the top senders,
receivers and protocols, the deviations and the receiver status. Every value
computed from flow samples is an estimate and is marked *estimated*, with its
samples, sampling rates and error on demand; interface counters pushed by the
devices are observed. How estimates, deviations and acceptance work is in
[docs/architecture.md](docs/architecture.md#traffic-analysis-sflow).

| Setting | Default | What it sets |
|---------|---------|--------------|
| `NETSCANNER_SFLOW_PORTS` | `6343` | UDP ports listened on and published: one port or one range of at most 8 (`6343-6344`), 1024 to 65535 |
| `NETSCANNER_SFLOW_BIND_ADDRESS` | `127.0.0.1` | Host address the ports are published on |
| `NETSCANNER_SFLOW_INTERVAL` | `300` | Seconds per aggregation interval (60 to 3600) |
| `NETSCANNER_SFLOW_TOP_N` | `20` | Senders, receivers and protocols kept per agent and interval (5 to 100) |
| `NETSCANNER_SFLOW_RETENTION` | `P7D` | How long traffic data is kept (`P1D` to `P90D`) |
| `NETSCANNER_SFLOW_MAX_DATAGRAM_BYTES`, `_MAX_RATE`, `_MAX_RATE_PER_AGENT` | `9216`, `5000`, `500` | Size and rate limits of the receiver |
| `NETSCANNER_SFLOW_DEVIATION_FACTOR`, `_BASELINE_INTERVALS`, `_MIN_BASELINE`, `_MIN_SAMPLES` | `3`, `12`, `6`, `30` | The deviation rule (hypotheses S1, S2) |

Compose publishes `${NETSCANNER_SFLOW_BIND_ADDRESS}:${NETSCANNER_SFLOW_PORTS}`
as UDP, the same numbers inside, so one port or one contiguous range. When
devices must send to host ports that are not contiguous, keep
`NETSCANNER_SFLOW_PORTS` at the port the service listens on and publish each
host port onto it with an override file next to the main one, for example
`docker-compose.sflow.yml`, used with
`-f docker-compose.yml -f docker-compose.sflow.yml`:

```yaml
services:
  sflow:
    ports: !override
      - "192.0.2.5:6343:6343/udp"
      - "192.0.2.5:2055:6343/udp"
```

Every entry must be UDP and end on a port the service listens on; the
deployment test checks that rule on such an override too.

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

### Tools for a capture

Three read-only tools help to check real sFlow without anyone reading its
content (docs/architecture.md, sFlow validation):

- `python scripts/flow_census.py FILE…` counts the datagrams of classic pcap
  files per protocol and version, and the sFlow v5 samples per type;
- `python scripts/flow_replay.py --target 127.0.0.1:PORT FILE…` replays their
  UDP payloads to a loopback port with the original timing;
- `python -m netscanner.sflow.coherence` (in the `sflow` container) compares
  the estimates with the counter samples, with neutral labels only.

The first two print counts only and need nothing beyond the Python standard
library. The chart of the *Traffic* page is drawn with
[uPlot](https://github.com/leeoniya/uPlot) 1.6.32 (MIT), loaded by that page
only.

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
- **sFlow has no authentication.** The receiver accepts datagrams whose
  agent address belongs to an inventoried device in scope, but any host
  that reaches the port can write such an address. Keep the port on
  loopback until devices send to it, then allow only their addresses in the
  host firewall ([setting up with real devices](#setting-up-with-real-devices)).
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
`lab-sw-03`, and the group of four phones. It checks that `api` and `collector` get the same
polling settings from Compose, monitors two interfaces of `lab-sw-01` and one
of `lab-sw-02`, waits for two samples of each, and checks an observed rate
above zero for `lab-sw-01` and an inferred, unreliable rate without
`above_speed` for `lab-sw-02`. With a free UDP port for `sflow`, it checks
that `sflow` publishes only that port and that stopping it leaves health at
200, and after the discovery reads the synthetic sFlow of `lab-sflow`: the
inbound estimate of `lab-sw-01`, an observed counter-sample rate, the top
sender of the pattern and the datagrams accepted from its agent. Then it logs
out and checks the routes answer 401 again. It removes everything at the end:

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

## Licence

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE).

Third-party code is not copied into the repository: dependencies are
declared and installed by the package managers. The topology map uses
[Cytoscape.js](https://js.cytoscape.org/) 3.35.0, MIT licence, pinned
exactly in `frontend/package.json` (decision in `openspec/config.yaml`).
Every source file carries an SPDX header with the authorship statement.

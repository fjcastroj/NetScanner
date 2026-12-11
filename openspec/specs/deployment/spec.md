# deployment Specification

## Purpose

Defines how NetScanner is packaged, started and health-checked on a single
server, and how its components are kept as separate processes.
## Requirements
### Requirement: RNF-09 Single-server deployment with Docker Compose
The system SHALL start on a single server with one Docker Compose command,
and SHALL NOT require installing any agent or software on the monitored
network devices.

#### Scenario: Clean start
- **WHEN** an administrator copies `.env.example` to `.env`, fills in the required secrets and runs `docker compose up`
- **THEN** the `db`, `api`, `collector`, `sflow` and `web` services start and report healthy
- **AND** the web interface is reachable in a browser on the configured host port

#### Scenario: Restart keeps data
- **WHEN** the stack is stopped and started again
- **THEN** the database content is preserved in a named volume

### Requirement: Database migrations before the services start
Database migrations SHALL run once, in a dedicated one-shot step, before the
API and the collector start. If the migrations fail, the API and the
collector SHALL NOT start.

#### Scenario: Fresh database
- **WHEN** the stack starts with an empty database
- **THEN** the migration step brings the schema to the latest revision and exits successfully before `api` and `collector` start

#### Scenario: Already migrated database
- **WHEN** the stack starts with a database already at the latest revision
- **THEN** the migration step makes no change and exits successfully

#### Scenario: Failed migration
- **WHEN** the migration step fails
- **THEN** `api` and `collector` are not started and the failure is visible in the migration step's logs

### Requirement: RNF-07 Independent components
The system SHALL run the web interface, the API, the SNMP collector, the sFlow receiver and the
database as separate services, so that each one can be restarted or fail
without stopping the others.

#### Scenario: Collector failure does not stop the API
- **WHEN** the `collector` service stops or crashes
- **THEN** the `api` and `web` services keep answering requests

#### Scenario: API restart does not stop the collector
- **WHEN** the `api` service is restarted
- **THEN** the `collector` service keeps running

#### Scenario: sFlow receiver failure does not stop the others
- **WHEN** the `sflow` service stops or crashes
- **THEN** the `api`, `web` and `collector` services keep running, and the traffic pages show the data stored until then

### Requirement: Recovery after a database outage
The API and the collector SHALL survive a temporary loss of the database and
resume normal operation when it returns, without being restarted.

#### Scenario: Database restarted
- **WHEN** the `db` service is restarted while the stack is running
- **THEN** the health endpoint answers 503 while the database is down and 200 again within 30 seconds of the database being healthy, without restarting `api`

#### Scenario: Collector waits for the database
- **WHEN** the database becomes unavailable while the collector is running
- **THEN** the collector logs the loss of connection, retries with increasing delays and continues once the database is back

### Requirement: Health endpoint
The API SHALL expose an unauthenticated health endpoint that reports whether
the API is running and whether the database is reachable, without revealing
versions, hostnames, connection strings or secrets.

#### Scenario: Database reachable
- **WHEN** a client requests `GET /api/health` and the database is reachable
- **THEN** the response status is 200 with `{"status": "ok", "database": "ok"}`

#### Scenario: Database unreachable
- **WHEN** a client requests `GET /api/health` and the database is not reachable
- **THEN** the response status is 503 with `{"status": "degraded", "database": "unavailable"}`
- **AND** the body contains no connection string, host name or error trace

### Requirement: Minimal network exposure
The default deployment SHALL publish on the host only the web interface port and the UDP ports configured for the `sflow` service in `NETSCANNER_SFLOW_PORTS` and `NETSCANNER_NETFLOW_PORTS`, all bound by default to the loopback address. No other service SHALL publish a port, the `sflow` service SHALL publish only UDP and only the configured ports, a port with an exporter assignment SHALL be published with the same number inside the container, and every container SHALL run as a non-root user.

#### Scenario: Database and API not published
- **WHEN** the stack runs with the default configuration
- **THEN** no host port is mapped to the `db`, `api` or `collector` services

#### Scenario: Only the configured flow ports besides the web
- **WHEN** the Compose files are checked with the default settings, with `NETSCANNER_SFLOW_PORTS` set to 2055 and `NETSCANNER_NETFLOW_PORTS` to 9995, and with `NETSCANNER_SFLOW_PORTS` set to `6343-6344`
- **THEN** `web` publishes its TCP port and `sflow` publishes, on `NETSCANNER_SFLOW_BIND_ADDRESS`, exactly the configured UDP ports of both settings with the same numbers inside the container, and no other port, protocol or service is published

#### Scenario: A port that is not configured
- **WHEN** a Compose file publishes for `sflow` a port that neither setting holds, or a TCP port
- **THEN** the deployment test fails and names the port

#### Scenario: A port in both flow settings
- **WHEN** the Compose files are checked with `NETSCANNER_SFLOW_PORTS` `6343-6344` and `NETSCANNER_NETFLOW_PORTS` `6344`
- **THEN** the deployment check fails and names both variables and port 6344

#### Scenario: Assigned port mapped onto another port
- **WHEN** an override file maps a host port onto a container port that `NETSCANNER_NETFLOW_EXPORTERS` assigns, with a different number, or maps two host ports onto one assigned port
- **THEN** the deployment check fails and names the port, because attribution by port needs one host port per container port

#### Scenario: API reached through the web service
- **WHEN** the browser requests a path under `/api/` on the web port
- **THEN** the web service forwards the request to the `api` service

### Requirement: Automated stack test
The repository SHALL include an automated test that builds and starts the
whole stack with throwaway secrets and verifies the deployment requirements
above, and that runs both locally and in CI.

#### Scenario: Stack test passes
- **WHEN** the stack test runs on a machine with Docker
- **THEN** it checks that all services become healthy, health answers 200 through the web port, `db` and `api` have no host ports, `sflow` publishes only its configured UDP ports of both settings, stopping `collector` leaves health at 200, stopping `sflow` leaves health at 200, restarting `db` recovers health to 200, and restarting the stack keeps data
- **AND** it removes the stack and its volumes when it finishes, even if a check fails

#### Scenario: Traffic of the lab
- **WHEN** the stack test runs with the lab override file and the lab discovery has completed
- **THEN** it waits for two sFlow intervals and checks through the web port that `lab-sw-01` has interface usage, that the generator's top sender is first, and that the receiver status shows accepted datagrams from `lab-sw-01`

#### Scenario: NetFlow of the lab
- **WHEN** the stack test runs with the lab override file and the lab discovery has completed
- **THEN** it checks through the web port that `srx-01` has NetFlow interface usage with counted parts marked observed, that its attribution is `netflow-port-assignment` on the assigned port and `netflow-source-address` on the unassigned port, that the receiver status shows the generator's lost flows, and that sFlow values of `lab-sw-01` are still present

### Requirement: Administrator commands in the deployment
The deployment documentation SHALL give the commands to create the administrator and reset its password with Docker Compose, and SHALL state that exposing NetScanner beyond the local machine requires a reverse proxy with TLS in front of the `web` service.

#### Scenario: First start
- **WHEN** an operator follows the README on a new installation
- **THEN** they create the administrator with one documented command and can log in

### Requirement: Stack test covers authentication
The automated stack test SHALL create an administrator with a throwaway password, check that settings, credential, run and inventory routes answer 401 without a session through the web port, log in, run a lab discovery, and log out.

#### Scenario: Stack test with authentication
- **WHEN** the stack test runs
- **THEN** the protected routes answer 401 before login, the lab run completes after login, and the same routes answer 401 again after logout

### Requirement: Host settings in Compose
`NETSCANNER_FDB_MAX_ROWS` and `NETSCANNER_HOST_RETENTION` SHALL reach the `api` and `collector` services from one Compose source, with the defaults of the host-location spec, and SHALL NOT be given to the migration service.

#### Scenario: Values other than the defaults
- **WHEN** the deployment test resolves the Compose file with `NETSCANNER_FDB_MAX_ROWS=1000` and `NETSCANNER_HOST_RETENTION=P60D`
- **THEN** both `api` and `collector` receive those values and `migrate` receives neither

#### Scenario: Defaults
- **WHEN** neither setting is given
- **THEN** both services receive 50000 and P30D

### Requirement: Stack test covers host location
The automated stack test SHALL, after the lab discovery, search through the web port a `lab-sw-01` host by IP address and check a `direct` location on its access port, search a host learned only on `ge-0/0/23` and check a `probable` location with reason `only_infrastructure_ports`, read `lab-sw-02`'s hosts and check `dot1qTpFdbTable` as `empty` (as snmpsim classifies a table it does not hold) and `dot1dTpFdbTable` as `ok`, and then check that none of the host addresses used appears in the logs of `api`, `collector`, `web` and `db`.

#### Scenario: Host location through the web port
- **WHEN** the stack test runs against the lab
- **THEN** the host checks pass and the logs of the four services hold none of the host MAC or IP addresses used

### Requirement: PostgreSQL logs no host data
The `db` service SHALL run with `log_statement=none`, `log_min_error_statement=panic`, `log_error_verbosity=terse`, `log_parameter_max_length=0`, `log_parameter_max_length_on_error=0` and `log_min_duration_statement=-1`, so that its log holds no statement, parameter or error DETAIL.

#### Scenario: Unique violation on a host address
- **WHEN** the stack test forces a unique violation on a documentation MAC address
- **THEN** the PostgreSQL log records the violation without the MAC address


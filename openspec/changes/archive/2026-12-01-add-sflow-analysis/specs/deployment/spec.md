## MODIFIED Requirements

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

### Requirement: Minimal network exposure
The default deployment SHALL publish on the host only the web interface port and the UDP ports configured for the `sflow` service in `NETSCANNER_SFLOW_PORTS`, both bound by default to the loopback address. No other service SHALL publish a port, the `sflow` service SHALL publish only UDP and only the configured ports, and every container SHALL run as a non-root user.

#### Scenario: Database and API not published
- **WHEN** the stack runs with the default configuration
- **THEN** no host port is mapped to the `db`, `api` or `collector` services

#### Scenario: Only the configured sFlow ports besides the web
- **WHEN** the Compose files are checked with the default settings and with `NETSCANNER_SFLOW_PORTS` set to 2055 and to `6343-6344`
- **THEN** `web` publishes its TCP port and `sflow` publishes, on `NETSCANNER_SFLOW_BIND_ADDRESS`, exactly the configured UDP ports with the same numbers inside the container, and no other port, protocol or service is published

#### Scenario: A port that is not configured
- **WHEN** a Compose file publishes for `sflow` a port that `NETSCANNER_SFLOW_PORTS` does not hold, or a TCP port
- **THEN** the deployment test fails and names the port

#### Scenario: API reached through the web service
- **WHEN** the browser requests a path under `/api/` on the web port
- **THEN** the web service forwards the request to the `api` service

### Requirement: Automated stack test
The repository SHALL include an automated test that builds and starts the
whole stack with throwaway secrets and verifies the deployment requirements
above, and that runs both locally and in CI.

#### Scenario: Stack test passes
- **WHEN** the stack test runs on a machine with Docker
- **THEN** it checks that all services become healthy, health answers 200 through the web port, `db` and `api` have no host ports, `sflow` publishes only its configured UDP ports, stopping `collector` leaves health at 200, stopping `sflow` leaves health at 200, restarting `db` recovers health to 200, and restarting the stack keeps data
- **AND** it removes the stack and its volumes when it finishes, even if a check fails

#### Scenario: Traffic of the lab
- **WHEN** the stack test runs with the lab override file and the lab discovery has completed
- **THEN** it waits for two sFlow intervals and checks through the web port that `lab-sw-01` has interface usage, that the generator's top sender is first, and that the receiver status shows accepted datagrams from `lab-sw-01`

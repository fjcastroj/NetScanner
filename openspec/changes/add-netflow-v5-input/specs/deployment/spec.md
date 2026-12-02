## MODIFIED Requirements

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

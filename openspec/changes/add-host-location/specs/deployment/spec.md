## ADDED Requirements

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

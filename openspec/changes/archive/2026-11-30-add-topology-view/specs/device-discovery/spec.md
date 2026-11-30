## MODIFIED Requirements

### Requirement: End-to-end discovery of the lab
A discovery run over the lab with seeds `srx-01`, `lab-sw-01` and the silent address 10.99.0.9, the lab range allowed and maximum depth 1, SHALL discover `srx-01` and `lab-sw-01` as seeds and `lab-sw-02` and `lab-sw-03` through LLDP, record 203.0.113.10 as `out_of_scope` and 10.99.0.9 as `no_response`, and finish as completed. The neighbours of `lab-sw-03` are at depth 2; the addresses they advertise are already candidates of the run, so they add no record.

#### Scenario: Lab run in tests
- **WHEN** the end-to-end test runs this discovery against the lab simulated in the test process
- **THEN** the four devices are stored with their interfaces and provenance, and the run report matches the lab manifest, with six candidates and one each for `no_response` and `out_of_scope`

#### Scenario: Lab run in Compose
- **WHEN** the stack test starts the stack with the lab override file `docker-compose.lab.yml`, saves these settings and starts a run through the API
- **THEN** the run finishes as completed and the device list returns the four lab devices

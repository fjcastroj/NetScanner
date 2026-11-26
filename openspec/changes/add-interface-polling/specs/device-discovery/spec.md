# Spec Delta

## MODIFIED Requirements

### Requirement: Runs executed by the collector
Discovery runs SHALL be created by the API as pending and executed by the collector, one at a time; a discovery run requested while another discovery run is pending or running SHALL be refused. Polling runs SHALL NOT count for this rule, and a discovery run SHALL NOT wait for a polling cycle to finish.

#### Scenario: Second run requested
- **WHEN** a discovery run is requested while another discovery run is pending or running
- **THEN** the request is refused with a message saying a run is already in progress

#### Scenario: Collector restarted mid-run
- **WHEN** the collector restarts during a run
- **THEN** that run is marked interrupted and the next pending run can start

#### Scenario: Discovery requested during a polling cycle
- **WHEN** a discovery run is requested while a polling cycle is running and no discovery run is active
- **THEN** the discovery run is accepted and the collector starts it without waiting for the cycle to finish

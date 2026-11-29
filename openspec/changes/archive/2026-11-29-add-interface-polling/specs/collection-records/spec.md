# Spec Delta

## MODIFIED Requirements

### Requirement: Devices reached by each run
The system SHALL record every device reached in a discovery run, whether new or already known, with how it was reached (seed, LLDP, CDP or IP-MAC table), its depth, the first query that reached it and whether it answered. A polling run SHALL record instead, in its summary, the devices it queried and the interfaces it did not query per reason, computed from its query records.

#### Scenario: Second run over a known network
- **WHEN** a second discovery run reaches the same ten devices as the first
- **THEN** the second run records ten devices reached, even though none of them is new

#### Scenario: Device that did not answer
- **WHEN** a candidate address within the allowed ranges does not answer
- **THEN** the run records it as reached without answer, with the way it was found

#### Scenario: Polling run
- **WHEN** a polling cycle queries two devices and one of them does not answer
- **THEN** no reached-device record is created for the cycle, and its summary lists both devices with the outcome of their queries

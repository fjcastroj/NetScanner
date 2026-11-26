# Spec Delta

## ADDED Requirements

### Requirement: RF-07 Interface monitoring
The web interface SHALL let the administrator switch monitoring on and off for each interface in the device detail, and SHALL provide a monitoring page that lists the monitored interfaces with their latest in and out rates, status, sample age and flags, showing whether each rate is observed or inferred, with all text in the translation files.

#### Scenario: Switching monitoring on
- **WHEN** the administrator switches monitoring on for an interface in the device detail
- **THEN** the switch shows the new state and the interface appears in the monitoring page

#### Scenario: Ceiling reached
- **WHEN** the API refuses a selection with the reason `monitor_limit`
- **THEN** the switch returns to off and a message gives the maximum number of monitored interfaces

#### Scenario: Unreliable rate
- **WHEN** a monitored interface's latest rate is inferred with the flag `unreliable`
- **THEN** the monitoring page marks it as inferred and unreliable, and the method and the reason are visible on demand

#### Scenario: No recent sample
- **WHEN** a monitored interface has status `not_current` or `no_sample`
- **THEN** the page shows that status and the time of the latest sample, if any, instead of a rate

#### Scenario: Page refresh
- **WHEN** the monitoring page is open
- **THEN** it refreshes its data every 30 seconds without reloading the page

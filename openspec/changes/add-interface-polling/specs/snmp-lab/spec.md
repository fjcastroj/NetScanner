# Spec Delta

## ADDED Requirements

### Requirement: Counters that change in the lab
The lab SHALL include, in the synthetic switches only, octet counters that increase over time: two 64-bit counters in `lab-sw-01` and one 32-bit counter in `lab-sw-02` with a rate high enough to wrap within a few minutes; the generator SHALL produce them, the manifest SHALL mark them as synthetic, and the real capture `srx-01` SHALL NOT be modified.

#### Scenario: Two cycles in Compose
- **WHEN** two polling cycles run in the Compose lab over the selected counters of `lab-sw-01`
- **THEN** the rate between them is greater than zero

#### Scenario: Real capture unchanged
- **WHEN** the generator runs
- **THEN** `srx-01`'s data is byte-identical to the committed capture

### Requirement: Counter sequences in the scripted agent
The scripted test agent SHALL be able to answer successive GET requests for an object with the next value of a given list, so that tests can reproduce counter wraps, resets, `sysUpTime` decreases, changes of `ifCounterDiscontinuityTime`, interfaces that disappear and `tooBig` answers without depending on time.

#### Scenario: Wrap reproduced
- **WHEN** a test gives the agent a 32-bit counter sequence that passes 2^32 − 1
- **THEN** successive polls receive the values of the list in order, including the value after the wrap

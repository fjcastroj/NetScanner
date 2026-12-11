## ADDED Requirements

### Requirement: Forwarding entries in provenance
Forwarding entries SHALL be records that evidence can cite, as IP-MAC entries are. The translations of a forwarding entry SHALL be observed cross-references whose sources cite the forwarding table query and the bridge port or VLAN table query used. Inferred host data (port roles and locations) SHALL cite forwarding entries with snapshots of the values used.

#### Scenario: Evidence citing a forwarding entry
- **WHEN** a location's evidence cites a forwarding entry with a snapshot of its port and VLAN
- **THEN** the evidence is accepted and still explains the location after that entry is updated or deleted

#### Scenario: Observed translation with a snapshot
- **WHEN** a port translation is written as observed with a snapshot in its sources
- **THEN** it is rejected, because observed derivations cite references only

### Requirement: Retention of host data apart from staleness
End-host forwarding entries and end-host IP-MAC entries (not of type `local`, and not holding a managed device's MAC address) SHALL be deleted when their last observation is older than the host data retention, and only then. The end-host parts of evaluation snapshots SHALL be removed when their run started earlier than that retention. Being stale SHALL NOT delete or modify any of them.

#### Scenario: Stale but within retention
- **WHEN** an IP-MAC entry was last seen 10 days ago, with a stale period of 7 days and a retention of 30 days
- **THEN** it is kept and read as stale

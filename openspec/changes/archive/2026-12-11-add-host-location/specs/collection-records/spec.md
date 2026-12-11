## ADDED Requirements

### Requirement: Forwarding row limit in the run summary
When a forwarding table walk reaches `NETSCANNER_FDB_MAX_ROWS`, the run summary SHALL list `fdb_max_rows` among the limits reached and SHALL name, in `fdb_row_limits`, the target address and the MIB object of each walk that reached it, with no row value.

#### Scenario: Two switches over the limit
- **WHEN** two switches' forwarding tables reach the row limit in one run
- **THEN** the run summary lists `fdb_max_rows` once and both switches in `fdb_row_limits`, and the run finishes as completed

#### Scenario: No limit reached
- **WHEN** no forwarding table reaches the limit
- **THEN** `fdb_row_limits` is empty and `fdb_max_rows` is not among the limits reached

### Requirement: Forwarding entries and host locations in evaluation snapshots
Evaluation snapshots SHALL use schema version 2: each device SHALL include its forwarding entries with their provenance and its forwarding-table attempt in the run, and the snapshot SHALL include the host locations computed in the same read with their kind, reason, method, flags, candidate ports and unconfirmed sightings, so that location accuracy can be measured after the data changes. A snapshot's end-host data SHALL be only what its run observed and SHALL exclude anything last seen before the host retention limit: forwarding entries present and last observed by the run, without history; IP-MAC entries last observed by the run; and the locations of the hosts the run observed. Each location SHALL keep the kind, reason and flags of the live view, computed with every sighting, and SHALL list only the sightings the run observed, counting the others per reason (`previous_run`, `retention_expired`) beside the evidence limit (`evidence_limit`). Snapshots of version 1 SHALL remain readable. When the run of a snapshot of either version started earlier than `NETSCANNER_HOST_RETENTION`, only its end-host data SHALL be removed, as the host-location spec defines, the time of removal SHALL be recorded as `host_data_removed_at`, and the rest SHALL be kept. The reader SHALL return a field `host_data` that tells the cases apart: `removed`, with that time, when the snapshot holds `host_data_removed_at`; otherwise `present` when the snapshot holds any end-host data (forwarding entries, host locations, or IP-MAC entries that are not `local` and do not hold a MAC address of a device in the snapshot), whatever its version; and `none_collected` only when it holds no end-host data at all.

#### Scenario: Evaluating locations of an old run
- **WHEN** a snapshot was requested for a lab run and a later run moves a host
- **THEN** reading the snapshot returns the forwarding entries and the host's location as they were when the run closed

#### Scenario: Snapshot past the host retention
- **WHEN** a version 2 snapshot's run started earlier than the host retention
- **THEN** reading it returns its devices, interfaces, neighbours, `local` IP-MAC entries and run figures, without `fdb`, `host_locations` or end-host IP-MAC entries, and with the time they were removed

#### Scenario: Host the run did not observe
- **WHEN** a run with a snapshot does not attempt the only switch that saw a host, whose live location still comes from an earlier run
- **THEN** the snapshot holds no location for that host and none of its forwarding entries

#### Scenario: Location from mixed runs
- **WHEN** a run with a snapshot observes a host only on an infrastructure port, and its access port was confirmed by an earlier run
- **THEN** the snapshot's location has the live view's kind, reason and flag `mixed_runs`, lists only the infrastructure sighting, and counts one sighting omitted as `previous_run`

#### Scenario: Snapshot of version 1
- **WHEN** a snapshot stored before this change is read
- **THEN** it is returned with schema version 1 and without forwarding entries or locations, with `host_data` `present` when it holds end-host IP-MAC entries and `none_collected` when it holds none

#### Scenario: Version 1 snapshot purged by the retention
- **WHEN** a version 1 snapshot that held end-host IP-MAC entries is read after the retention purged it
- **THEN** it is returned with schema version 1, without end-host IP-MAC entries, and with `host_data` `removed` and its `host_data_removed_at` time

#### Scenario: Purged snapshot told apart from one without host data
- **WHEN** two snapshots are read: a version 2 snapshot whose end-host data was removed by the retention, and a version 2 snapshot of a run with no forwarding entries, no locations and only `local` IP-MAC entries
- **THEN** the first has `host_data` `removed` with its `host_data_removed_at` time, and the second has `host_data` `none_collected` without a removal time, so a reader never takes a purged snapshot for one that had no hosts

#### Scenario: Snapshot with end-host IP-MAC entries only
- **WHEN** a version 2 snapshot has no forwarding entries and no locations, but holds end-host IP-MAC entries
- **THEN** its `host_data` is `present`, not `none_collected`

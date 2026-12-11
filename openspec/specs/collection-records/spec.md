# collection-records Specification

## Purpose

Records every collection run and every individual query with its outcome,
so that each datum can point to the query that produced it and the
evaluation can be computed from stored records instead of logs.
## Requirements
### Requirement: Collection runs
The system SHALL record each collection run with its kind (discovery, rediscovery or polling), its status, when it was requested, started and finished, and a copy of the parameters it used without any secret.

#### Scenario: Run lifecycle
- **WHEN** a run is created, started and finished
- **THEN** its status moves from pending to running to completed, failed or interrupted, and each transition stores its time

#### Scenario: Parameters without secrets
- **WHEN** a discovery run is created with seeds, allowed ranges, exclusions, maximum depth and a credential
- **THEN** the stored parameters include the seeds, ranges, exclusions, depth and a reference to the credential, but never the community or any key

#### Scenario: Run interrupted by a restart
- **WHEN** the collector starts and finds runs left in running state by a previous process
- **THEN** those runs are marked as interrupted with the time this was detected

### Requirement: RF-06 Outcome of every query
The system SHALL store one record per SNMP query with the target address, the device if already identified, the MIB object, the operation, the outcome, the number of rows, the number of requests sent, the start time and the duration.

#### Scenario: Table with rows
- **WHEN** a walk of `LLDP-MIB::lldpRemTable` returns rows
- **THEN** the query is stored with outcome `ok` and the number of rows

#### Scenario: Supported but empty table
- **WHEN** a table is supported by the device but has no rows
- **THEN** the query is stored with outcome `empty`

#### Scenario: Information not available
- **WHEN** the device reports that the object does not exist
- **THEN** the query is stored with outcome `not_available`

#### Scenario: No answer
- **WHEN** the device does not answer within the timeout and retries
- **THEN** the query is stored with outcome `no_response`

#### Scenario: Answer interrupted
- **WHEN** a walk returns some rows and then stops answering or returns an error
- **THEN** the query is stored with outcome `partial`, the rows received are kept, and they are not used to mark other data as absent

#### Scenario: Error answer
- **WHEN** the device answers with an SNMP error status or the response cannot be decoded
- **THEN** the query is stored with outcome `error` and an error category

### Requirement: No answer is not a diagnosis
The system SHALL record a missing answer as `no_response` without attributing it to a wrong credential, an unreachable host or a filter, because SNMPv2c gives no way to tell them apart.

#### Scenario: Wrong community
- **WHEN** a query is sent with a community the device does not accept and the device stays silent
- **THEN** the query is stored as `no_response`, with no claim that the community was wrong

### Requirement: Auditable outcome classification
The system SHALL store, for every query classified as empty or not available, the indicator the classification was based on (noSuchObject, noSuchInstance, endOfMibView or end of subtree), so that the classification can be checked for each vendor.

#### Scenario: Classification checked per vendor
- **WHEN** the queries of a run are reviewed
- **THEN** each empty or not available outcome shows the indicator returned by the device

### Requirement: Errors without sensitive detail
Query and run records SHALL store errors as a short category and SHALL NOT store credentials, raw exception text or full responses.

#### Scenario: Error recorded
- **WHEN** a query fails with an exception whose text contains connection details
- **THEN** only the category is stored, and a test with canary values confirms that no secret is stored

### Requirement: Complete queries
The system SHALL treat a query as complete only when its outcome is ok or empty and it has no rejected rows, and only complete queries SHALL be used to decide that a datum is absent.

#### Scenario: Query with rejected rows
- **WHEN** a walk returns all its rows but one of them is rejected by validation
- **THEN** the query keeps outcome `ok` with its rejected count, the valid rows are stored, and the query is not complete for deciding absence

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

### Requirement: Records for the evaluation (OE6)
The stored records SHALL allow computing, for each run and without reading logs, the devices it reached and how, the devices that were new, the time from the start of the run to its end, and the count of each query outcome by vendor and MIB object.

#### Scenario: Evaluation figures from the records
- **WHEN** a completed discovery run is analysed
- **THEN** a database query over the stored records returns its duration, the devices reached, the new devices and the outcome counts per vendor and MIB object

### Requirement: Evaluation snapshots
When a snapshot is requested at the start of a run, the system SHALL generate it as part of closing the run, with a consistent read during which no other run can write observations, so that the run can be evaluated later even after the data changes.

#### Scenario: Evaluating an old run
- **WHEN** a snapshot was requested for a run and later runs change interfaces and neighbours
- **THEN** reading the snapshot returns the devices, interfaces, neighbour entries and IP-MAC entries as they were when the run closed, with their provenance

#### Scenario: Data updated by another run before closing
- **WHEN** a datum seen in the run was confirmed again by another run before this run closed
- **THEN** the snapshot marks that datum with the run that last confirmed it, instead of attributing the newer value to this run

#### Scenario: Snapshot not requested
- **WHEN** an evaluation asks for the snapshot of a run that did not request one
- **THEN** the system reports that the run cannot be reconstructed retrospectively

#### Scenario: Snapshot without secrets or excluded data
- **WHEN** a snapshot is taken
- **THEN** it contains no credential and none of the attributes excluded by data minimisation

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


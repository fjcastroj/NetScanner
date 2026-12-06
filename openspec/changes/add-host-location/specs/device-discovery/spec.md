## MODIFIED Requirements

### Requirement: RF-03 RF-04 Collection per device
For each authorised candidate that answers, the system SHALL read the system group, `ifTable`, `ifXTable`, the device's address table, ENTITY-MIB model columns, LLDP local data, local ports, remote table and management addresses, the CDP cache, the IP-MAC tables, and, on devices with bridge ports, the bridge port table, the interface stack table, a forwarding table and the VLAN table, recording every query with its outcome and storing results through the store's contract.

#### Scenario: Device in the lab
- **WHEN** `srx-01` is discovered from its seed
- **THEN** its 259 interfaces, its addresses and its IP-MAC entries are stored, and each query is recorded with its outcome

#### Scenario: Table not implemented
- **WHEN** a device answers `noSuchObject` to the probe of `entPhysicalTable`, as the scripted agent does
- **THEN** the query is recorded as `not_available`, the model is inferred from `sysDescr`, and discovery of that device continues

#### Scenario: Partial walk
- **WHEN** a walk of `ifXTable` ends as `partial`
- **THEN** only the received columns are stored, as not retrieved for the rest, and no interface is considered absent because of that walk

#### Scenario: IP-MAC fallback
- **WHEN** `ipNetToPhysicalTable` is `not_available` or `empty`, as in `lab-sw-02`
- **THEN** `ipNetToMediaTable` is read as well and its entries record that table as their source

#### Scenario: Switch in the lab
- **WHEN** `lab-sw-01` is discovered
- **THEN** its bridge port table, `ifStackTable`, `dot1qTpFdbTable` and the `dot1qVlanFdbId` column of `dot1qVlanCurrentTable` are read after the IP-MAC tables, each recorded with its outcome, and its learned forwarding entries are stored

## ADDED Requirements

### Requirement: RF-13 Forwarding tables
The system SHALL read, after the IP-MAC tables of a device, `BRIDGE-MIB::dot1dBasePortTable`, and only when it ends as `ok` or `partial` SHALL it read the `ifStackStatus` column of `IF-MIB::ifStackTable`, then `Q-BRIDGE-MIB::dot1qTpFdbTable`, then `BRIDGE-MIB::dot1dTpFdbTable` when the first is `not_available` or `empty`, and, when Q-BRIDGE-MIB gave rows, only the `dot1qVlanFdbId` column of `Q-BRIDGE-MIB::dot1qVlanCurrentTable`. Each forwarding table walk SHALL be bounded by `NETSCANNER_FDB_MAX_ROWS`. These walks SHALL use the run's authorised targets, credential, datagram budget and limits, like every other table.

#### Scenario: Switch without Q-BRIDGE-MIB
- **WHEN** a scripted agent that answers `noSuchObject` for Q-BRIDGE-MIB and has `dot1dTpFdbTable` rows is discovered
- **THEN** `dot1qTpFdbTable` is recorded as `not_available`, `dot1dTpFdbTable` is read and its entries record that table as their source, and `dot1qVlanCurrentTable` is not read

#### Scenario: Lab switch with BRIDGE-MIB only
- **WHEN** `lab-sw-02` is discovered
- **THEN** `dot1qTpFdbTable` is recorded as `empty` (snmpsim answers `noSuchInstance` for a table it does not hold), `dot1dTpFdbTable` is read and its entries record that table as their source, and `dot1qVlanCurrentTable` is not read

#### Scenario: Empty Q-BRIDGE-MIB and BRIDGE-MIB not available
- **WHEN** `dot1qTpFdbTable` is `empty` and `dot1dTpFdbTable` is `not_available`
- **THEN** the attempt is `complete` and cites the `dot1qTpFdbTable` query

#### Scenario: Device without bridge ports
- **WHEN** a device answers `noSuchObject` to the probe of `dot1dBasePortTable`, or the table is empty
- **THEN** that query is recorded with its outcome, the attempt is `not_bridge`, and neither `ifStackTable` nor any forwarding or VLAN table is read on that device

#### Scenario: Bridge port table that does not answer or fails
- **WHEN** the walk of `dot1dBasePortTable` has no response, or ends with an error
- **THEN** no further forwarding table is read on that device, and the attempt is `no_response`, or `error` with the error category, citing the `dot1dBasePortTable` query; the device is not taken for one that is not a bridge

#### Scenario: Switch without interface stack table
- **WHEN** a scripted agent without `ifStackTable` is discovered, and `lab-sw-02`, whose table snmpsim classifies as `empty`
- **THEN** `ifStackTable` is recorded as `not_available` and `empty` respectively, and the forwarding table is still read

#### Scenario: Interface stack table that does not answer
- **WHEN** the scripted agent stops answering during the walk of `ifStackTable`
- **THEN** the query is recorded as `no_response` or `partial` with its category, and the forwarding table is still read if the datagram budget allows it

#### Scenario: Bridge without forwarding tables
- **WHEN** a scripted agent with bridge ports and without either forwarding table is discovered
- **THEN** `dot1qTpFdbTable` and `dot1dTpFdbTable` are both recorded as `not_available`, no forwarding entry is stored, and the attempt is `not_available`

#### Scenario: Lab bridge without forwarding entries
- **WHEN** `lab-sw-03` is discovered
- **THEN** `dot1qTpFdbTable` and `dot1dTpFdbTable` are both recorded as `empty` (snmpsim), no forwarding entry is stored, and the attempt is `complete`

#### Scenario: Empty forwarding table
- **WHEN** `dot1qTpFdbTable` and `dot1dTpFdbTable` are both supported and without rows
- **THEN** both are recorded as `empty`, no forwarding entry is stored, and earlier entries of that device are no longer present

#### Scenario: Forwarding table that does not answer
- **WHEN** the scripted agent stops answering during the walk of `dot1qTpFdbTable`
- **THEN** the query is recorded as `no_response` or `partial` with its category, nothing is declared absent, and the run continues with the next device

#### Scenario: Row limit reached
- **WHEN** a forwarding table has more rows than `NETSCANNER_FDB_MAX_ROWS`
- **THEN** the walk ends as `partial` with category `row_limit`, the rows received are stored, and the run summary names the limit, the device and the table

#### Scenario: Datagram budget exhausted before the forwarding tables
- **WHEN** the run's datagram budget runs out before a device's forwarding tables
- **THEN** they are not queried, and the run summary records the datagram limit as for any other table

### Requirement: Forwarding-table attempt per device
Each discovery run SHALL record, for each device it attempts, one forwarding-table attempt with run, device, status, the forwarding table query when one was sent, and a detail.
- The status SHALL be `complete` when the forwarding table walk ended as `ok` or `empty`.
- Otherwise it SHALL be `partial`, `no_response`, `skipped` (the detail names the run limit), `error`, `not_available` (both forwarding tables) or `not_bridge`.
- A candidate that does not answer the run and is a stored address of exactly one device SHALL record `no_response` for that device.
- `not_bridge` SHALL be recorded only when `dot1dBasePortTable` is `empty` or `not_available`.
- An exception isolated to the device before or during these walks SHALL record `error` without a query and with the fixed detail `exception`, never the exception's message or type. The detail SHALL come from a closed list: run limit names, `exception`, or a query error category.
- When several addresses of one device are attempted in a run, the recorded attempt SHALL be replaced only by one of higher rank: `complete`, `partial`, `error`, `not_available`, `not_bridge`, `no_response`, `skipped`, in that order. The forwarding tables of a device SHALL NOT be read again in a run after a `complete` read.

The attempt SHALL hold no host data.

#### Scenario: Complete attempt
- **WHEN** `lab-sw-01`'s `dot1qTpFdbTable` walk ends as `ok`
- **THEN** its attempt is `complete` and cites that query

#### Scenario: Attempt skipped by the budget
- **WHEN** the datagram budget runs out before `lab-sw-02`'s forwarding tables
- **THEN** its attempt is `skipped` with detail `max_datagrams` and no query

#### Scenario: Device that does not answer the run
- **WHEN** `lab-sw-02`'s address is a candidate of a run and the device does not answer
- **THEN** an attempt `no_response` is recorded for `lab-sw-02`

#### Scenario: Partial attempt
- **WHEN** `dot1qTpFdbTable` ends as `partial` with category `row_limit`
- **THEN** the attempt is `partial`, cites the query, and its detail names the category

#### Scenario: Device that is not a bridge
- **WHEN** `srx-01` is discovered and its `dot1dBasePortTable` is not `ok` or `partial`
- **THEN** its attempt is `not_bridge`

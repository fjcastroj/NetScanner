## ADDED Requirements

### Requirement: Forwarding cases for host location
The generator SHALL add to the synthetic switches, without drawing any new random value and without modifying `srx-01`, forwarding entries that exercise each location rule:
- the five `lab-sw-02` hosts also learned on `lab-sw-01` bridge port 25, which becomes the aggregate `ae0`;
- two further hosts taken from `srx-01`'s `ipNetToPhysicalTable`, used nowhere else, learned only on `lab-sw-01` `ge-0/0/23`;
- the first `lab-sw-01` host also learned in filtering database 3 on `ge-0/0/21`;
- a logical unit `ge-0/0/23.0` on `lab-sw-01`, with `ifIndex` 550 and `ifType` 53, `ifTable` and `ifXTable` rows written with fixed values, bridge port 24 pointing to it, and `ifStackTable` rows `550.524`, `0.550` and `524.0` with status `active`;
- an aggregate `ae0` on `lab-sw-01`, with `ifIndex` 560 and `ifType` 161 (`ieee8023adLag`), `ifTable` and `ifXTable` rows written with fixed values, members `ge-0/0/24` (525) and `ge-0/0/25` (526) through the active `ifStackTable` rows `560.525`, `560.526`, `0.560`, `525.0` and `526.0`, bridge port 25 pointing to it, bridge port 26 removed and `dot1dBaseNumPorts` 25;
- `lab-sw-02`'s MAC address no longer learned by `lab-sw-01` on bridge port 25, so that `ae0`'s only role signals come from the LLDP entry on its member `ge-0/0/24`.

LLDP SHALL keep reporting `srx-01` on the physical `ge-0/0/23` and `lab-sw-02` on the member `ge-0/0/24`. The case SHALL test the aggregate rule without depending on any vendor's behaviour. The manifest SHALL list these entries, the logical unit and the aggregate as synthetic, with the hosts' MAC addresses derived from `srx-01`.

#### Scenario: Only the new cases change
- **WHEN** the generator runs with the new cases
- **THEN** every line of `lab-sw-01` and `lab-sw-02` is identical to the previous output except the forwarding table lines, `lab-sw-01`'s bridge ports 24, 25 and 26 and `dot1dBaseNumPorts`, and the logical unit's and aggregate's `ifTable`, `ifXTable` and `ifStackTable` rows; and `srx-01`'s data is byte-identical to the committed capture

#### Scenario: Aggregate with a member towards lab-sw-02
- **WHEN** `lab-sw-01`'s `dot1dBasePortTable`, `ifTable`, `ifStackTable` and `lldpRemTable` are read
- **THEN** bridge port 25 has `dot1dBasePortIfIndex` 560, `ifType` of 560 is `ieee8023adLag`, `ifStackTable` has `560.525` and `560.526` active, there is no bridge port 26, the `lldpRemTable` entry of `lab-sw-02` is on local port `ge-0/0/24`, and no learned forwarding entry of `lab-sw-01` holds a MAC address of `lab-sw-02`

#### Scenario: Bridge port on a logical unit
- **WHEN** `lab-sw-01`'s `dot1dBasePortTable` and `ifStackTable` are read
- **THEN** bridge port 24 has `dot1dBasePortIfIndex` 550, `ifName` of 550 is `ge-0/0/23.0`, `ifStackTable` has `550.524` active, and the `lldpRemTable` entry of `srx-01` is still on local port `ge-0/0/23`

#### Scenario: Switch without interface stack table
- **WHEN** `lab-sw-02` is queried
- **THEN** it holds no `ifStackTable` row, and a walk of `ifStackTable` is classified as `empty`, because snmpsim answers `noSuchInstance` to a GET of an OID it does not hold (lab limitation; `not_available` is covered with the scripted agent)

#### Scenario: ARP addresses of learned hosts
- **WHEN** `lab-sw-01`'s forwarding table and `srx-01`'s `ipNetToPhysicalTable` are read
- **THEN** every MAC address learned by `lab-sw-01` on an access port, and each of the two hosts learned only on `ge-0/0/23`, has an entry in `srx-01`'s table

#### Scenario: Entries to discard
- **WHEN** the lab's forwarding tables are read
- **THEN** `lab-sw-01` has `self` and `mgmt` entries and `lab-sw-02` has a `self` entry

#### Scenario: Switch with BRIDGE-MIB only
- **WHEN** `lab-sw-02` is queried
- **THEN** it answers `dot1dTpFdbTable` with rows, holds no `dot1qTpFdbTable` row, and a walk of `dot1qTpFdbTable` is classified as `empty` (same lab limitation)

#### Scenario: Reproducible output
- **WHEN** the generator runs twice
- **THEN** the files are byte-identical

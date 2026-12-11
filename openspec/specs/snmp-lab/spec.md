# snmp-lab Specification

## Purpose

Defines the test lab: an anonymised real capture and synthetic devices
generated reproducibly, each with its origin in a manifest, runnable with one
command, plus synthetic sFlow and NetFlow v5 generators. Real devices are
identified only by their vendor.
## Requirements
### Requirement: Origin of every lab device and value
Every lab device SHALL be listed in a manifest with its origin: real and anonymised, synthetic, or synthetic with values derived from a real device, in which case the manifest names which values (for example MAC addresses or IP addresses) and from which device. Real devices also record their vendor, the capture date and the anonymisation applied, without any real address, name or identifier. A real device SHALL be identified only by its vendor: its model and firmware are recorded as the synthetic values that replaced them, and the anonymisation note says so.

#### Scenario: Real device in the lab
- **WHEN** the manifest is read
- **THEN** `srx-01` appears as a real and anonymised Juniper firewall captured on 2026-11-03, with the synthetic model `lab00` and firmware `JUNOS 0.0R0.0`, and the anonymisation note says that model, firmware, the build-date field, copyright years and the product object identifier were replaced

#### Scenario: Synthetic device in the lab
- **WHEN** a synthetic switch is listed
- **THEN** it is marked as synthetic and the README explains which behaviours it models and which hypotheses it does not prove

#### Scenario: Synthetic device with derived values
- **WHEN** a synthetic switch uses MAC addresses taken from `srx-01`'s IP-MAC table
- **THEN** the manifest marks those values as derived from `srx-01`, so a reader can tell real, derived and invented data apart

### Requirement: Small network for iteration 1
The lab SHALL form a small network: the real firewall `srx-01`, a synthetic switch with LLDP towards a second synthetic switch, forwarding entries for MAC addresses taken from the firewall's IP-MAC table, and a second synthetic switch without LLDP-MIB and with 32-bit counters only. The first synthetic switch SHALL also hold a small `ipNetToPhysicalTable`, produced by the generator, with entries for `srx-01` (its management address and its MAC address, derived from `srx-01`), for the second switch and for the address where no agent answers, so that IP-MAC following can reach lab addresses. The first synthetic switch SHALL report six LLDP neighbours: the second switch; `lab-ap-01`, advertising an address outside the lab range; `srx-01` on its uplink, with chassis identifier, system name, port identifier and management address derived from `srx-01`; `lab-ph-01`, advertising the address where no agent answers and identified by a chassis identifier of subtype networkAddress holding that same IPv4 address; `lab-cam-01`, advertising no management address; and the third synthetic switch `lab-sw-03` at 10.99.0.4 on `ge-0/0/22`. `lab-sw-03` SHALL have LLDP-MIB and report `lab-sw-01` on `ge-0/0/0` with the port identifier of `lab-sw-01`'s `ge-0/0/22`, so that the two report each other with coherent ports; report `lab-ap-01` with the same chassis identifier that `lab-sw-01` sees; and report four phones, `lab-ph-02` to `lab-ph-05`, with the telephone capability and no management address. Every capability value SHALL follow the `LldpSystemCapabilitiesMap` bit order, and `srx-01`'s data SHALL NOT be modified for any of them.

#### Scenario: Consistent addresses across devices
- **WHEN** the synthetic switches are generated
- **THEN** the MAC addresses of their forwarding entries and the addresses of their neighbours match those in `srx-01` and in each other, so that later changes can locate hosts and infer links

#### Scenario: Edge cases present
- **WHEN** the lab is queried
- **THEN** it includes a neighbour advertising a management address outside the lab range, a neighbour advertising an address in the lab range where no agent answers, a neighbour advertising no management address, a table that is supported but empty, and a device without `ifXTable`

#### Scenario: IP-MAC entries towards lab addresses
- **WHEN** `lab-sw-01`'s `ipNetToPhysicalTable` is read
- **THEN** it holds exactly the entries for 10.99.0.13 with `srx-01`'s MAC address, for 10.99.0.3 with `lab-sw-02`'s MAC address and for 10.99.0.9 with an invented MAC address, and the manifest lists the `srx-01` MAC address among the values derived from `srx-01`

#### Scenario: Neighbour derived from srx-01
- **WHEN** `lab-sw-01`'s `lldpRemTable` and `lldpRemManAddrTable` are read
- **THEN** the entry on `ge-0/0/23` has `srx-01`'s `lldpLocChassisIdSubtype` and `lldpLocChassisId`, its `lldpLocSysName` and `lldpLocSysDesc`, the `ifName` of the interface holding 10.99.0.13 as port identifier with subtype interfaceName, and the management address 10.99.0.13, and the manifest lists those values among the values derived from `srx-01`

#### Scenario: Neighbour without management address
- **WHEN** `lab-sw-01`'s `lldpRemManAddrTable` is read
- **THEN** it has rows for every neighbour except `lab-cam-01`

#### Scenario: Capabilities in bit order
- **WHEN** the capabilities of `lab-sw-01`'s neighbours are decoded with the LLDP bit definition
- **THEN** `lab-sw-02` is a bridge, `lab-ap-01` a WLAN access point, `srx-01` a router, `lab-ph-01` a telephone and `lab-cam-01` a station only

#### Scenario: Real capture unchanged by the new neighbours
- **WHEN** the generator runs with the new neighbours
- **THEN** `srx-01`'s data is byte-identical to the committed capture

#### Scenario: Network-address chassis identifier
- **WHEN** `lab-sw-01`'s `lldpRemTable` is read
- **THEN** the entry of `lab-ph-01` has `lldpRemChassisIdSubtype` 5 and `lldpRemChassisId` with the octets `01 0a 63 00 09` (IPv4 10.99.0.9), an invented value that the manifest marks as synthetic

#### Scenario: Third switch with a mutual link
- **WHEN** `lab-sw-01`'s and `lab-sw-03`'s `lldpRemTable` are read
- **THEN** `lab-sw-01` reports `lab-sw-03`'s chassis identifier with remote port `ge-0/0/0` on its `ge-0/0/22`, and `lab-sw-03` reports `lab-sw-01`'s chassis identifier `02:00:00:aa:01:00` with remote port `ge-0/0/22` on its `ge-0/0/0`

#### Scenario: Neighbour seen by two switches and a group of phones
- **WHEN** `lab-sw-03`'s `lldpRemTable` is read
- **THEN** it reports `lab-ap-01` with chassis identifier `02:00:00:aa:03:00`, as `lab-sw-01` does, and four phones with capabilities `24` (bridge and telephone, as phones advertise them) and no row in `lldpRemManAddrTable`

#### Scenario: Third switch in Compose
- **WHEN** the lab override file starts the lab
- **THEN** `lab-sw-03` answers SNMP on 10.99.0.4 with the lab community, and the manifest lists it as synthetic

### Requirement: Reproducible synthetic data
Synthetic data SHALL be produced by a generator in the repository from a fixed seed and the anonymised real data, so that running it again gives byte-identical files.

#### Scenario: Regenerating
- **WHEN** the generator runs twice
- **THEN** the files are identical, and an automated test checks it

### Requirement: Lab runnable with one command
The lab SHALL start with a Compose override file in which each device has its own address in 10.99.0.0/24 on a dedicated network, and the tests SHALL be able to start the same data locally without Compose.

#### Scenario: Compose lab file
- **WHEN** `docker compose -f docker-compose.yml -f docker-compose.lab.yml up` runs
- **THEN** every lab device answers SNMP on its address, and the collector can reach them

#### Scenario: Tests without Compose
- **WHEN** the client tests run on a developer machine or in CI
- **THEN** they start snmpsim with the lab data on local ports and do not depend on Compose or on the real network

### Requirement: Scripted test agent for what snmpsim cannot do
The tests SHALL include a scripted SNMP agent that answers from a small data set with standard semantics (`noSuchObject` for unknown object types, `noSuchInstance` for unknown instances) and can be told to delay, stop answering mid-walk, return an error status, return non-increasing OIDs or send malformed datagrams.

#### Scenario: Classification tested against both agents
- **WHEN** the classification tests run
- **THEN** the cases that snmpsim can reproduce run against snmpsim, and `noSuchObject`, mid-walk timeouts, error statuses, non-increasing OIDs and malformed responses run against the scripted agent

### Requirement: Real data scoped to the captured device
Behaviour observed in real lab data SHALL be recorded as an observation of that captured device on that capture date, never as general behaviour of the vendor, and missing data SHALL be recorded as what was observed, not as lack of support, unless the column probe answered `noSuchObject`.

#### Scenario: Unimplemented MIB
- **WHEN** `srx-01` answers `noSuchObject` for ENTITY-MIB
- **THEN** the vendor note says that ENTITY-MIB was not implemented on that captured Juniper firewall on that date, not that Juniper devices lack it

#### Scenario: Supported table without data
- **WHEN** `srx-01` has no LLDP neighbours and the probe of `lldpRemTable` answers `noSuchInstance`
- **THEN** the note says that the LLDP remote table is supported and was empty in that capture, not that LLDP is unsupported

### Requirement: Lab limitations documented
The lab README SHALL state what the lab cannot reproduce, at least that snmpsim never answers `noSuchObject`, that synthetic switches do not prove vendor behaviour, and which hypotheses (H1 to H3, H6) remain pending.

#### Scenario: Reading the limitations
- **WHEN** a reader opens `lab/README.md`
- **THEN** the limitations and pending hypotheses are listed with the reason each one is pending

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

### Requirement: Synthetic sFlow in the lab
The lab SHALL include a synthetic sFlow v5 generator, marked as synthetic in the manifest, that sends datagrams to the `sflow` service from `lab-sw-01`'s address 10.99.0.2 with agent address 10.99.0.2, following a known pattern of documentation addresses: fixed senders, receivers and protocols, flow samples whose sampling rates alternate between two values, counter samples for two interfaces of `lab-sw-01`, and one spike interval after a configurable number of regular intervals. The pattern SHALL be produced by code in the repository, so that the tests can compute the expected aggregates exactly. No real capture SHALL be used, and `srx-01`'s data SHALL NOT be modified.

#### Scenario: Generator in Compose
- **WHEN** the lab override starts the stack
- **THEN** the generator sends from 10.99.0.2 to the `sflow` service on the lab network, and its datagrams are accepted once the lab discovery has stored `lab-sw-01`

#### Scenario: Expected aggregates
- **WHEN** the tests feed the generator's datagrams for one interval to the decoder and the aggregator
- **THEN** the stored estimates equal the values computed from the pattern, with each sample scaled by its own sampling rate

#### Scenario: Deviation provoked
- **WHEN** the generator reaches its spike interval
- **THEN** the spiking sender exceeds the deviation factor over its baseline with more than the minimum samples

#### Scenario: Synthetic addresses only
- **WHEN** the generator's pattern is checked
- **THEN** every sampled address is in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24, every MAC address is locally administered, and the confidentiality check passes

#### Scenario: Decoder test datagrams
- **WHEN** the decoder tests run
- **THEN** they use datagrams built by the generator's code: valid ones, truncated ones, ones with inconsistent lengths, ones with version 4, ones with unknown sample and record types, ones with an unknown agent address, and synthetic NetFlow v5, NetFlow v9 and IPFIX headers; the same code writes the synthetic pcap files of the flow census tests

### Requirement: Synthetic NetFlow v5 in the lab
The lab SHALL include a synthetic NetFlow v5 generator, marked as synthetic in the manifest, built from the same image as the sFlow generator, that sends datagrams to the `sflow` service from `lab-srx-01`'s address 10.99.0.13 on a port assigned to that address and, optionally, on an unassigned port where the lab enables source attribution. Its pattern SHALL be produced by code in the repository so that the tests can compute every expected value exactly: fixed flows between documentation addresses through two `ifIndex` values that `srx-01` holds, flows wholly inside an interval and flows across interval boundaries, TCP, UDP and ICMP, one spike interval after a configurable number of regular intervals, one datagram withheld every configurable number of datagrams, and an unsampled header by default or a header with mode 1 and a configurable interval. `srx-01`'s SNMP data SHALL NOT be modified.

#### Scenario: Generator in Compose
- **WHEN** the lab override starts the stack
- **THEN** the NetFlow generator sends from 10.99.0.13 to the `sflow` service on the lab network, and its datagrams are attributed to `srx-01` once the lab discovery has stored it

#### Scenario: Expected values
- **WHEN** the tests feed the generator's datagrams for three intervals to the decoder and the aggregator
- **THEN** the counted and apportioned parts, the lost flows and the top senders equal the values computed from the pattern

#### Scenario: Sampled header
- **WHEN** the generator runs with a sampling interval of 100
- **THEN** every value is scaled by 100, marked `sampled` and inferred, with the variance computed from the pattern

#### Scenario: Synthetic addresses only
- **WHEN** the generator's pattern is checked
- **THEN** every flow address is in 192.0.2.0/24, 198.51.100.0/24 or 203.0.113.0/24 and the confidentiality check passes

#### Scenario: Decoder test datagrams
- **WHEN** the NetFlow v5 decoder tests run
- **THEN** they use datagrams built by the generator's code: valid ones, truncated ones, ones whose count does not match the length, ones with count 0 and 31, ones with trailing bytes, ones with impossible records and ones with sequence gaps, and the same code writes the synthetic pcap files of the census tests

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

### Requirement: Device identity limited to the vendor in lab data
Lab data SHALL NOT contain the model, family with model number, software release, image build-date field, vendor copyright years or product object identifier of any real device. The real capture SHALL use the synthetic description `Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, anonymised lab capture (NetScanner lab)` in `sysDescr` and `lldpLocSysDesc`, in the format the Juniper model rule matches, and the `sysObjectID` `1.3.6.1.4.1.2636.99999.1`. Synthetic switches SHALL use the generic models `lab01` (Juniper enterprise, `1.3.6.1.4.1.2636.99999.2`) and `lab02` (Fortinet enterprise, `1.3.6.1.4.1.12356.99999.1`). Every object identifier SHALL stay in its vendor's enterprise and outside its product branches.

#### Scenario: Real capture
- **WHEN** `lab/snmpsim/data/srx-01.snmprec` is read
- **THEN** its `sysDescr` and `lldpLocSysDesc` are the synthetic description, its `sysObjectID` is `1.3.6.1.4.1.2636.99999.1`, and every other line is unchanged from the anonymised capture

#### Scenario: Synthetic switches
- **WHEN** the generator writes `lab-sw-01`, `lab-sw-02` and `lab-sw-03`
- **THEN** their descriptions name `lab01` or `lab02` and say they are synthetic, and their object identifiers are the generic ones of their vendor's enterprise

#### Scenario: Derived neighbour description
- **WHEN** `lab-sw-01` advertises `srx-01` as an LLDP neighbour
- **THEN** the remote description is the synthetic description read from the capture

#### Scenario: Behaviour kept
- **WHEN** the lab is discovered
- **THEN** `srx-01`'s vendor is inferred as Juniper and `lab-sw-02`'s as Fortinet from the enterprise number, and the Juniper rule infers model `lab00` and version `0.0R0.0` for `srx-01` only

#### Scenario: Anonymisation run again
- **WHEN** the identity step `lab/sanitize_identity.py` runs on an anonymised capture of a Juniper device whose `sysDescr`, `lldpLocSysDesc` and `sysObjectID` hold a model, a release, a build-date field and a product object identifier
- **THEN** the output holds exactly the synthetic description and `1.3.6.1.4.1.2636.99999.1`, every other line is unchanged, running it on its own output or on the committed `srx-01.snmprec` changes nothing, and a capture of any other enterprise is rejected without printing its values


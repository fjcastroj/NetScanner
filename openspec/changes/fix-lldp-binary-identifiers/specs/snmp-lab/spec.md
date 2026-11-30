## MODIFIED Requirements

### Requirement: Small network for iteration 1
The lab SHALL form a small network: the real firewall `srx-01`, a synthetic switch with LLDP towards a second synthetic switch, forwarding entries for MAC addresses taken from the firewall's IP-MAC table, and a second synthetic switch without LLDP-MIB and with 32-bit counters only. The first synthetic switch SHALL also hold a small `ipNetToPhysicalTable`, produced by the generator, with entries for `srx-01` (its management address and its MAC address, derived from `srx-01`), for the second switch and for the address where no agent answers, so that IP-MAC following can reach lab addresses. The first synthetic switch SHALL report five LLDP neighbours: the second switch; `lab-ap-01`, advertising an address outside the lab range; `srx-01` on its uplink, with chassis identifier, system name, port identifier and management address derived from `srx-01`; `lab-ph-01`, advertising the address where no agent answers and identified by a chassis identifier of subtype networkAddress holding that same IPv4 address; and `lab-cam-01`, advertising no management address. Every capability value SHALL follow the `LldpSystemCapabilitiesMap` bit order, and `srx-01`'s data SHALL NOT be modified for any of them.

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

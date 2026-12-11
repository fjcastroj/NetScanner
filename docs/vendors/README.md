# Verified vendor behaviour

NetScanner never assumes how a vendor implements a MIB. This folder records
behaviour that has been **verified** on real devices, with one file per
vendor and device type, for example `fortinet-firewall.md`. Devices of the
evaluation network are identified only by their vendor and device type:
never by model, software release, name, serial or location. Their model and
release stay with the raw capture, outside the repository.

Captures from the company network stay outside the repository and are never
given to AI tools (see [../confidentiality.md](../confidentiality.md)). Only
the anonymised conclusions below enter the repository. Use lab or
documentation addresses and fictitious names (`lab-sw-01`) in every example.

## Data to capture per device

| Object | Used to check |
|--------|---------------|
| `LLDP-MIB::lldpLocChassisIdSubtype`, `lldpLocChassisId` | H3, identity by chassis id |
| `LLDP-MIB::lldpLocPortTable` | H1, local port mapping |
| `LLDP-MIB::lldpRemTable` | neighbour entries |
| `LLDP-MIB::lldpRemManAddrTable` | management addresses |
| `IF-MIB::ifTable`, `IF-MIB::ifXTable` | H1, H2, interface names and speeds |
| `IP-MIB::ipAddressTable` or `IP-MIB::ipAddrTable` | device addresses |
| `SNMPv2-MIB::sysObjectID` | enterprise number and vendor registry |
| `SNMPv2-MIB::sysDescr` | model and version fragments, if any |
| `ENTITY-MIB::entPhysicalModelName` | observed model |
| `BRIDGE-MIB::dot1dBasePortTable`, `IF-MIB::ifStackTable`, `Q-BRIDGE-MIB::dot1qTpFdbTable`, `BRIDGE-MIB::dot1dTpFdbTable`, `Q-BRIDGE-MIB::dot1qVlanCurrentTable` (`dot1qVlanFdbId`) | HL1 to HL3, HL5, HL8, HL9: forwarding entries, port and VLAN translation |
| `IP-MIB::ipNetToPhysicalTable`, `IP-MIB::ipNetToMediaTable` | HL4, ARP tables per VDOM or routing instance |
| sFlow v5 datagrams, as counts of `scripts/flow_census.py` and results of `netscanner.sflow.coherence` | S2, S4, sample and record types the agent sends |
| NetFlow v5 datagrams, as counts of `scripts/flow_census.py` (sampling modes and intervals, lost flows), the receiver status after a replay or a live export, and `python -m netscanner.sflow.coherence --source netflow --counters snmp` with the same interfaces monitored by polling | NF1 to NF6 |

For each object, also note the query outcome (ok, empty, not available, no
response, partial, error) and the indicator returned (`noSuchObject`,
`noSuchInstance`, `endOfMibView` or end of subtree).

## Hypotheses

The status is per captured device and capture date. "Confirmed" holds only
for the devices listed; every other device, and any other model or release
of the same vendor, stays pending until it is captured.

| Id | Hypothesis | How to verify | Status |
|----|------------|---------------|--------|
| H1 | `lldpLocPortNum` may or may not equal `ifIndex` | Compare `lldpLocPortTable` with `ifXTable` on each captured device | Pending: not testable on the Juniper firewall capture (no local port entries) |
| H2 | `ifIndex` values persist across reboots | Two comparable captures around a reboot; with only one capture it stays pending and is documented as a limitation | Pending: one capture only |
| H3 | Chassis identifiers are unique and stable | Uniqueness across the captured devices; stability needs comparable captures over time. Check HA clusters and virtual chassis, which may share one chassis id and model | Pending: one device captured (the Juniper firewall, a chassis cluster) |
| H4 | The agent distinguishes `noSuchObject` from `noSuchInstance` on a column probe | GET on columns of implemented and unimplemented objects, without index | Confirmed for the captured Juniper firewall; pending elsewhere |
| H5 | GETBULK works, is faster than GETNEXT, and its limits on repetitions | Walk times and errors with 10, 25 and 50 repetitions against GETNEXT | Confirmed for the captured Juniper firewall (no errors up to 50); pending elsewhere |
| H6 | A FortiSwitch in FortiLink mode answers SNMP on its own address, and with which tables | Capture of a managed FortiSwitch on its own address | Pending: no FortiSwitch captured (not applicable to the Juniper firewall) |
| N1 | A device advertises to its LLDP neighbours the same chassis id subtype and value as its own `lldpLocChassisId` | For each pair of discovered devices that see each other, compare the neighbour's remote chassis id with the device's stored one | Pending: the Juniper firewall capture has no LLDP neighbours (`add-device-neighbors` D3) |
| N2 | The management address advertised over LLDP is one of the device's own addresses | For linked and unlinked neighbours whose advertised address answered, check the device's address table | Pending: no capture with LLDP neighbours (`add-device-neighbors` D3) |
| T1 | Two devices that report each other over LLDP advertise as port id the same string their neighbour receives, so that the topology can confirm the link | List the mutual reports with different ports (`mutual_ports_disagree`) per model | Pending: no capture with mutual LLDP reports (`add-topology-view` risks) |
| S1 | A deviation factor of 3 over a baseline of 12 intervals finds real spikes without flooding the list | Deviations over some days of real traffic, reviewed with the network administrators | Pending: the TFE validates with one 10-minute capture only (`add-sflow-analysis` D13) |
| S2 | 30 flow samples are enough at the sampling rates in use | Error bounds of the coherence check per sampling rate | Pending: replay of one real capture by the author |
| S3 | On the evaluation server (Docker Engine on Linux) the UDP source address reaches the container unchanged | Compare the recorded source address with the agent address of accepted devices | Pending; on Docker Desktop it is rewritten to the bridge gateway (`add-sflow-analysis` D3) |
| S4 | A real sFlow agent announces an address that discovery stores for its device | The `unknown_agent` count of the receiver status after replaying a real capture | Pending: replay of one real capture by the author |
| N3 | A device that advertises a networkAddress chassis id (an IP phone, for example) has that address among its own | For neighbours linked by `neighbor-chassis-address`, compare with the device's address table | Pending: no capture with such a neighbour (`fix-lldp-binary-identifiers` D5) |
| NF1 | The Juniper firewall's header carries the sampling it applies: mode 1 or 2 and interval N with `forwarding-options sampling` and `rate N`, 0 when it exports every flow of its flow table | The census's sampling mode and interval lines, compared by the author with the exporter's configuration; the NetFlow-against-SNMP coherence: a median ratio near 1 with a header of 0 confirms counting, a ratio stable near 1/N refutes it | Pending: no NetFlow capture or export checked yet (`add-netflow-v5-input` D6) |
| NF2 | The Juniper firewall fills `input` and `output` with the SNMP `ifIndex` of its interfaces, non-zero for transit flows | Share of NetFlow interface rows marked not in the inventory after a replay; coherence rows for the polled interfaces | Pending (`add-netflow-v5-input` D9) |
| NF3 | `flow_sequence` counts exported flows per engine, restarts only with the exporting process, and one process writes each (exporter, port, engine) key | Lost flows counted by the census on the capture equal those of the receiver after a clean loopback replay; and the census's sequence diagnostic (`add-netflow-sequence-census`) concludes `single_sequence_per_record` with `conclusive` evidence. Datagram counting would not show as count − 1 lost per datagram: an exporter that advances by 1 per datagram is behind the expected sequence (gaps behind, d = 1 − count, …, −1), which the receiver counts as out of order, giving the flows back; the diagnostic then concludes `single_sequence_per_datagram`. An `interleaved_by_*` conclusion refutes the single writer; anything `insufficient` leaves it open | Pending (`add-netflow-v5-input` D10, `add-netflow-sequence-census` D12) |
| NF6 | Several export processes of one device, for example one per processing unit, write datagrams with the same engine values to the same collector port, each with its own sequence | An `interleaved_by_source_port` conclusion with `conclusive` evidence in the census's sequence diagnostic makes it plausible; confirming it needs the exporter's configuration or documentation. `compatible_with_interleaving` from the reconstructed chains alone never confirms it | Pending (`add-netflow-sequence-census` D12) |
| NF3-issue | Known issue of the receiver, pending analysis: with an exporter that advances per datagram, the current rule (`netflow/sequence.py`) counts the gaps behind as out of order and gives their flows back. The receiver never stores a negative value (`netflow/records.py` clamps the sum at 0 per interval), but out-of-order datagrams can cancel real losses of the same interval, so a lost-flow counter at zero does not prove that there were no losses | The `add-netflow-sequence-census` diagnostic on the real captures: a `single_sequence_per_datagram` conclusion, or many gaps behind with `current_rule` losses near 0, would make it relevant. Whether and how to correct the receiver depends on that result | Pending analysis; out of scope of `add-netflow-sequence-census`, receiver unchanged |
| NF4 | Flows respect the configured active and inactive timeouts, and `first` and `last` agree with `sys_uptime` | `flow_time_invalid` and `flow_span_exceeded` near 0 and a stable clock offset in the receiver status | Pending (`add-netflow-v5-input` D10) |
| NF5 | On the evaluation host the exporter's datagrams reach the assigned port with a rewritten source, so port assignment is the usable method | The receiver status: datagrams on the assigned port attributed with `netflow-port-assignment`, no `unknown_exporter` on it | Pending; behind Docker Desktop the source is rewritten (`add-sflow-analysis` D3) |
| HL1 | Juniper switches (ELS) and the Juniper firewall in switching mode implement `dot1qTpFdbTable` with learned entries as status `learned` (3); `dot1dTpFdbTable` is empty or limited to one VLAN | Walk both tables on each device; compare with `show ethernet-switching table`; count entries per status | Pending (`add-host-location`) |
| HL2 | `dot1dBasePortIfIndex` gives the `ifIndex` of a logical unit or of the physical port, and for a logical unit `ifStackTable` names the physical port as its lower layer | Compare the mapped `ifIndex` with `ifName`, and the translated port with the LLDP local port; count each `stack_failure` reason | Pending (`add-host-location`) |
| HL3 | The filtering database id differs from the VLAN tag, and `dot1qVlanFdbId` maps each VLAN to a distinct filtering database | Compare `dot1qVlanFdbId` with the VLAN configuration; count `fdb_id_shared` and `fdb_id_not_mapped` | Pending (`add-host-location`) |
| HL4 | The Fortinet firewall and the Juniper firewall expose their ARP table through `ipNetToPhysicalTable` or `ipNetToMediaTable`, complete across VDOMs and routing instances | Compare the walked entries with the ARP command output per VDOM or routing instance | Pending (`add-host-location`) |
| HL5 | Real forwarding tables stay well below 50 000 rows per switch and are walked within the datagram budget | Row counts and walk times of the first real run; `fdb_row_limits` empty; the durations logged by the host search and the device view | Pending (`add-host-location`) |
| HL6 | Forwarding and ARP entries live long enough for a discovery run to find active hosts | Share of reference hosts found per run, at different times | Pending (`add-host-location`) |
| HL7 | IP phones with a PC port advertise telephone with bridge, and access points advertise WLAN access point | Capabilities of the LLDP neighbours on access ports in the first real run | Pending (`add-host-location`) |
| HL8 | On Junos, LLDP neighbours of an aggregated link are reported on the member interfaces, not on `ae0`, and `dot1dBasePortIfIndex` points to `ae0.0` over `ae0` (`ieee8023adLag`) | On a switch with an aggregated uplink, compare `lldpRemTable` local ports with the `ifStackTable` members, and check that the uplink's role is `infrastructure` by a member signal; to check on the real switch | Pending (`add-host-location`) |
| HL9 | Agents answer `noSuchObject` to a GET of a table they do not implement; some may answer `noSuchInstance`, as snmpsim does, so `not_available` is taken for `empty` | GET a column of an unimplemented table and record the exception value | Pending (`add-host-location`) |

Verified devices: [Juniper firewall, anonymised capture of 2026-11-03](juniper-firewall.md).

Vendor rules (`netscanner.vendors`) exist only for captured formats: Juniper
has the `sysDescr` model rule described in [juniper-firewall.md](juniper-firewall.md).
Fortinet has no capture and therefore no rule.

Until a hypothesis is verified for a device, NetScanner keeps treating the
behaviour as an assumption. For H1, a port mapped by number is stored as
inferred with the method `lldp-portnum-equals-ifindex` (see
[../provenance.md](../provenance.md)).

## Template

Copy this into `docs/vendors/<vendor>-<device type>.md`, with no model or
software release:

```markdown
# <Vendor> <device type>, anonymised capture of <date>

- Verified on: <date>, <number of devices> device(s)
- Capture: anonymised, kept outside the repository
- SNMP versions tried: <v2c / v3>

## Query outcomes

| Object | Outcome | Indicator | Notes |
|--------|---------|-----------|-------|
| LLDP-MIB::lldpLocPortTable | ok | end of subtree | |

## Hypotheses

| Id | Result | Evidence (anonymised) |
|----|--------|-----------------------|
| H1 | lldpLocPortNum equals ifIndex: yes / no / partly | e.g. port 3 -> ifIndex 3 on all ports |
| H2 | pending / persisted across a reboot | |
| H3 | unique among the captured devices: yes / no; stable: pending | |

## Other behaviour

- <e.g. ifXTable missing, sysDescr format, vendor-specific tables>
```

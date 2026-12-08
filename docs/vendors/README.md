# Verified vendor behaviour

NetScanner never assumes how a vendor implements a MIB. This folder records
behaviour that has been **verified** on real devices, with one file per
vendor, model and firmware version. For example, `fortinet-lab-model-7.2.md`
uses a model and version from the device, never its name, serial or
location.

Captures from the company network stay outside the repository and are never
given to AI tools (see [../confidentiality.md](../confidentiality.md)). Only
the anonymised conclusions below enter the repository. Use lab or
documentation addresses and fictitious names (`lab-sw-01`) in every example.

## Data to capture per model and firmware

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
| sFlow v5 datagrams, as counts of `scripts/flow_census.py` and results of `netscanner.sflow.coherence` | S2, S4, sample and record types the agent sends |
| NetFlow v5 datagrams, as counts of `scripts/flow_census.py` (sampling modes and intervals, lost flows), the receiver status after a replay or a live export, and `python -m netscanner.sflow.coherence --source netflow --counters snmp` with the same interfaces monitored by polling | NF1 to NF6 |

For each object, also note the query outcome (ok, empty, not available, no
response, partial, error) and the indicator returned (`noSuchObject`,
`noSuchInstance`, `endOfMibView` or end of subtree).

## Hypotheses

The status is per model and firmware. "Confirmed" holds only for the models
listed; every other model stays pending until it is captured.

| Id | Hypothesis | How to verify | Status |
|----|------------|---------------|--------|
| H1 | `lldpLocPortNum` may or may not equal `ifIndex` | Compare `lldpLocPortTable` with `ifXTable` on each model | Pending: not testable on the SRX1500 capture (no local port entries) |
| H2 | `ifIndex` values persist across reboots | Two comparable captures around a reboot; with only one capture it stays pending and is documented as a limitation | Pending: one capture only |
| H3 | Chassis identifiers are unique and stable | Uniqueness across the captured devices; stability needs comparable captures over time. Check HA clusters and virtual chassis, which may share one chassis id and model | Pending: one device captured (an SRX chassis cluster) |
| H4 | The agent distinguishes `noSuchObject` from `noSuchInstance` on a column probe | GET on columns of implemented and unimplemented objects, without index | Confirmed for Juniper SRX1500, JUNOS 19.4R3.11; pending elsewhere |
| H5 | GETBULK works, is faster than GETNEXT, and its limits on repetitions | Walk times and errors with 10, 25 and 50 repetitions against GETNEXT | Confirmed for Juniper SRX1500, JUNOS 19.4R3.11 (no errors up to 50); pending elsewhere |
| H6 | A FortiSwitch in FortiLink mode answers SNMP on its own address, and with which tables | Capture of a managed FortiSwitch on its own address | Pending: no FortiSwitch captured (not applicable to the SRX1500) |
| N1 | A device advertises to its LLDP neighbours the same chassis id subtype and value as its own `lldpLocChassisId` | For each pair of discovered devices that see each other, compare the neighbour's remote chassis id with the device's stored one | Pending: the SRX1500 capture has no LLDP neighbours (`add-device-neighbors` D3) |
| N2 | The management address advertised over LLDP is one of the device's own addresses | For linked and unlinked neighbours whose advertised address answered, check the device's address table | Pending: no capture with LLDP neighbours (`add-device-neighbors` D3) |
| T1 | Two devices that report each other over LLDP advertise as port id the same string their neighbour receives, so that the topology can confirm the link | List the mutual reports with different ports (`mutual_ports_disagree`) per model | Pending: no capture with mutual LLDP reports (`add-topology-view` risks) |
| S1 | A deviation factor of 3 over a baseline of 12 intervals finds real spikes without flooding the list | Deviations over some days of real traffic, reviewed with the network administrators | Pending: the TFE validates with one 10-minute capture only (`add-sflow-analysis` D13) |
| S2 | 30 flow samples are enough at the sampling rates in use | Error bounds of the coherence check per sampling rate | Pending: replay of one real capture by the author |
| S3 | On the evaluation server (Docker Engine on Linux) the UDP source address reaches the container unchanged | Compare the recorded source address with the agent address of accepted devices | Pending; on Docker Desktop it is rewritten to the bridge gateway (`add-sflow-analysis` D3) |
| S4 | A real sFlow agent announces an address that discovery stores for its device | The `unknown_agent` count of the receiver status after replaying a real capture | Pending: replay of one real capture by the author |
| N3 | A device that advertises a networkAddress chassis id (an IP phone, for example) has that address among its own | For neighbours linked by `neighbor-chassis-address`, compare with the device's address table | Pending: no capture with such a neighbour (`fix-lldp-binary-identifiers` D5) |
| NF1 | A Juniper SRX header carries the sampling it applies: mode 1 or 2 and interval N with `forwarding-options sampling` and `rate N`, 0 when it exports every flow of its flow table | The census's sampling mode and interval lines, compared by the author with the exporter's configuration; the NetFlow-against-SNMP coherence: a median ratio near 1 with a header of 0 confirms counting, a ratio stable near 1/N refutes it | Pending: no NetFlow capture or export checked yet (`add-netflow-v5-input` D6) |
| NF2 | The SRX fills `input` and `output` with the SNMP `ifIndex` of its interfaces, non-zero for transit flows | Share of NetFlow interface rows marked not in the inventory after a replay; coherence rows for the polled interfaces | Pending (`add-netflow-v5-input` D9) |
| NF3 | `flow_sequence` counts exported flows per engine, restarts only with the exporting process, and one process writes each (exporter, port, engine) key | Lost flows counted by the census on the capture equal those of the receiver after a clean loopback replay; and the census's sequence diagnostic (`add-netflow-sequence-census`) concludes `single_sequence_per_record` with `conclusive` evidence. Datagram counting would not show as count − 1 lost per datagram: an exporter that advances by 1 per datagram is behind the expected sequence (gaps behind, d = 1 − count, …, −1), which the receiver counts as out of order, giving the flows back; the diagnostic then concludes `single_sequence_per_datagram`. An `interleaved_by_*` conclusion refutes the single writer; anything `insufficient` leaves it open | Pending (`add-netflow-v5-input` D10, `add-netflow-sequence-census` D12) |
| NF6 | Several export processes of one device, for example one per processing unit, write datagrams with the same engine values to the same collector port, each with its own sequence | An `interleaved_by_source_port` conclusion with `conclusive` evidence in the census's sequence diagnostic makes it plausible; confirming it needs the exporter's configuration or documentation. `compatible_with_interleaving` from the reconstructed chains alone never confirms it | Pending (`add-netflow-sequence-census` D12) |
| NF3-issue | Known issue of the receiver, pending analysis: with an exporter that advances per datagram, the current rule (`netflow/sequence.py`) counts the gaps behind as out of order and gives their flows back. The receiver never stores a negative value (`netflow/records.py` clamps the sum at 0 per interval), but out-of-order datagrams can cancel real losses of the same interval, so a lost-flow counter at zero does not prove that there were no losses | The `add-netflow-sequence-census` diagnostic on the real captures: a `single_sequence_per_datagram` conclusion, or many gaps behind with `current_rule` losses near 0, would make it relevant. Whether and how to correct the receiver depends on that result | Pending analysis; out of scope of `add-netflow-sequence-census`, receiver unchanged |
| NF4 | Flows respect the configured active and inactive timeouts, and `first` and `last` agree with `sys_uptime` | `flow_time_invalid` and `flow_span_exceeded` near 0 and a stable clock offset in the receiver status | Pending (`add-netflow-v5-input` D10) |
| NF5 | On the evaluation host the exporter's datagrams reach the assigned port with a rewritten source, so port assignment is the usable method | The receiver status: datagrams on the assigned port attributed with `netflow-port-assignment`, no `unknown_exporter` on it | Pending; behind Docker Desktop the source is rewritten (`add-sflow-analysis` D3) |

Verified models: [Juniper SRX1500, JUNOS 19.4R3.11](juniper-srx1500.md).

Vendor rules (`netscanner.vendors`) exist only for captured formats: Juniper
has the `sysDescr` model rule described in [juniper-srx1500.md](juniper-srx1500.md).
Fortinet has no capture and therefore no rule.

Until a hypothesis is verified for a model, NetScanner keeps treating the
behaviour as an assumption. For H1, a port mapped by number is stored as
inferred with the method `lldp-portnum-equals-ifindex` (see
[../provenance.md](../provenance.md)).

## Template

Copy this into `docs/vendors/<vendor>-<model>-<firmware>.md`:

```markdown
# <Vendor> <model>, firmware <version>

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

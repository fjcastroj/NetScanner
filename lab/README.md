# NetScanner SNMP lab

A small simulated network for development, automated tests and the parts of
the evaluation that the real network cannot cover. It mixes one **real,
anonymised** device with **synthetic** switches. [manifest.yaml](manifest.yaml)
records the origin of every device and of every value set derived from
another device.

## Devices and IP plan

Network `netscanner-lab`, 10.99.0.0/24, gateway 10.99.0.1.

| Address | Device | Origin | What it is |
|---------|--------|--------|------------|
| 10.99.0.13 | `srx-01` | real, anonymised | Juniper firewall (synthetic model `lab00`, firmware `JUNOS 0.0R0.0`), captured 2026-11-03 |
| 10.99.0.2 | `lab-sw-01` | synthetic | Juniper-like access switch with LLDP and Q-BRIDGE |
| 10.99.0.3 | `lab-sw-02` | synthetic | Fortinet-like switch without LLDP-MIB or `ifXTable` |
| 10.99.0.4 | `lab-sw-03` | synthetic | Juniper-like access switch with LLDP only, for the topology |
| 10.99.0.9 | none | - | address in the lab range where nothing answers; advertised over LLDP by `lab-ph-01` |
| 203.0.113.10 | `lab-ap-01` | synthetic | only advertised over LLDP; outside the lab range |
| none | `lab-ph-01`, `lab-cam-01` | synthetic | LLDP neighbours of `lab-sw-01` only, with no agent |
| none | `lab-ph-02` to `lab-ph-05` | synthetic | phones reported by `lab-sw-03` only, with no agent |

Each device is a separate snmpsim container with its own address, started by
the Compose override file `docker-compose.lab.yml`. The lab community is `netscanner-lab`; it is accepted
only by lab data.

## What each device models

- **`srx-01`** is a lab fixture made from one capture of one device. Its data
  describes that captured Juniper firewall on that date, not Juniper devices in
  general. Its model and firmware are recorded only as the synthetic `lab00`
  and `JUNOS 0.0R0.0` (see [docs/vendors/juniper-firewall.md](../docs/vendors/juniper-firewall.md)).
  These synthetic values, and the generic `sysObjectID`
  `1.3.6.1.4.1.2636.99999.1`, are written by the identity step of the
  anonymisation, `lab/sanitize_identity.py`, so anonymising the capture again
  cannot bring back the real ones (see
  [docs/confidentiality.md](../docs/confidentiality.md)).
  It has 259 interfaces with 64-bit counters and `ifHighSpeed`, about 427
  IPv4 IP-MAC entries in both `ipNetToPhysicalTable` and `ipNetToMediaTable`,
  `ipAddressTable` and `ipAddrTable`, LLDP local system data without local
  port entries, an empty LLDP remote table, and no ENTITY-MIB.
- **`lab-sw-01`** models an access switch:
  - bridge port `n` is `ifIndex 500+n` and LLDP port number `n`, so neither
    equals the `ifIndex`;
  - LLDP local ports use the interface name subtype;
  - six LLDP neighbours. `lab-sw-03` on `ge-0/0/22` reports `lab-sw-01` back
    with coherent ports; the other five are one-sided (none of them reports
    `lab-sw-01`):
    - `lab-sw-02` advertising 10.99.0.3: linked to the inventory by address
      only, because `lab-sw-02` has no LLDP chassis identifier;
    - `lab-ap-01` advertising an address in 203.0.113.0/24, outside the
      scope;
    - `srx-01` on the uplink ge-0/0/23, with `srx-01`'s own chassis
      identifier, system name and description, the `ifName` of its
      management interface as port, and 10.99.0.13 (all derived from
      `srx-01`): linked by chassis identifier and by address;
    - `lab-ph-01` advertising 10.99.0.9, where nothing answers, with a chassis
      id of subtype networkAddress (5) holding that same IPv4 address, as IP
      phones often identify themselves (`fix-lldp-binary-identifiers`);
    - `lab-cam-01` advertising no management address.

    Their capabilities follow `LldpSystemCapabilitiesMap` (bit 0 most
    significant): bridge, WLAN access point, router, telephone and station
    only. `srx-01` itself still reports no neighbour;
  - `dot1qTpFdbTable` with FDB ids 3 and 4 mapped to VLANs 10 and 20 through
    `dot1qVlanFdbId`, so FDB ids differ from VLAN ids;
  - 30 host MAC addresses from `srx-01` learned on access ports, `srx-01`'s
    MAC on the uplink, `self` entries and a `mgmt` entry;
  - the host location cases (see [Host location cases](#host-location-cases)):
    a logical unit `ge-0/0/23.0` under bridge port 24, a link aggregate `ae0`
    under bridge port 25, their `ifStackTable` rows, and further forwarding
    entries;
  - a small `ipNetToPhysicalTable` on `irb.0` with three entries: 10.99.0.13
    with `srx-01`'s MAC address (derived), 10.99.0.3 with `lab-sw-02`'s MAC
    address and 10.99.0.9 with an invented MAC address. The same three
    addresses are also advertised over LLDP, and LLDP candidates come first,
    so with `lab-sw-01` as the only seed discovery reaches them through LLDP.
    IP-MAC following is then seen in `srx-01`'s entries, at depth 2.
- **`lab-sw-02`** models a smaller switch:
  - no LLDP-MIB, so it is seen from `lab-sw-01` only, a one-sided neighbour;
  - no `ifXTable`, so only 32-bit counters;
  - `dot1dTpFdbTable` with `lab-sw-01` and 5 hosts from `srx-01`;
  - those hosts also in `ipNetToMediaTable`, and an `ipNetToPhysicalTable`
    without rows (supported but empty).
- **`lab-sw-03`** models a second access switch, only for the topology
  (`add-topology-view`):
  - 12 ports `ge-0/0/0` to `ge-0/0/11`, LLDP with the interface name subtype,
    no FDB and no IP-MAC table;
  - on `ge-0/0/0`, `lab-sw-01` with remote port `ge-0/0/22`: each switch
    reports the other with the other's own local port id, a confirmed link;
  - on `ge-0/0/1`, `lab-ap-01` with the same chassis id that `lab-sw-01`
    sees: one neighbour reported by two switches;
  - on `ge-0/0/2` to `ge-0/0/5`, the phones `lab-ph-02` to `lab-ph-05`
    (capabilities bridge and telephone, no management address): a group of
    phones of one switch;
  - it is reached through LLDP from `lab-sw-01` at depth 1. Its neighbours'
    addresses are already candidates of the run, so the run report keeps one
    `no_response` and one `out_of_scope`.

Synthetic devices carry generic `sysObjectID` values in their vendor's
enterprise (Juniper or Fortinet), outside its product branch, so the vendor is
still inferred and no real model is named. Their `sysDescr` says "synthetic lab
device" with the generic models `lab01` and `lab02`, and the manifest marks them
as synthetic.

## Host location cases

`add-host-location` (design D14) adds to `lab-sw-01` the cases that the
location rules need. They are written with fixed values, without drawing any
random value, so every other line of the files is unchanged; a test
generates the files with and without them and compares. The manifest lists
them under `location_cases`.

| Case | Data | Expected location |
|------|------|-------------------|
| Host on one access port | a `lab-sw-01` host learned only on `ge-0/0/1` | `direct`, `single_access_port` |
| Host on two access ports | the first `lab-sw-01` host, on `ge-0/0/0` in VLAN 20 and on `ge-0/0/21` in VLAN 10 | `probable`, `multiple_access_ports` |
| Hosts behind an aggregate | the five `lab-sw-02` hosts, also learned on `lab-sw-01` bridge port 25 (`ae0`) | `direct` on their `lab-sw-02` port, without `stack_unverified`: `lab-sw-02` holds no `ifStackTable`, which snmpsim answers as `empty`; the `ae0` sighting is infrastructure |
| Hosts only on the uplink | two further `srx-01` ARP hosts, learned only on bridge port 24 | `probable`, `only_infrastructure_ports`, on `ge-0/0/23` after the stack translation |
| Entries to discard | `self` and `mgmt` entries on `lab-sw-01`, a `self` entry on `lab-sw-02` | not stored |

Interfaces and stack rows:

- **Logical unit.** `ge-0/0/23.0`, `ifIndex` 550, `ifType` 53 (propVirtual),
  over `ge-0/0/23` (524). Bridge port 24 points to it, as bridge ports point
  to units on Junos. LLDP still reports `srx-01` on the physical
  `ge-0/0/23`, so the uplink is infrastructure only if the translation works.
- **Link aggregate.** `ae0`, `ifIndex` 560, `ifType` 161 (`ieee8023adLag`),
  with members `ge-0/0/24` (525) and `ge-0/0/25` (526). Bridge port 25 points
  to it; bridge port 26 is removed, because a member is not a bridge port of
  its own, and `dot1dBaseNumPorts` is 25. LLDP reports `lab-sw-02` on the
  member `ge-0/0/24`.
- **`ifStackTable`**, all rows `active`: `0.550`, `550.524`, `524.0`,
  `0.560`, `560.525`, `560.526`, `525.0` and `526.0`. `lab-sw-02` and
  `lab-sw-03` have none.
- The two new interfaces have constant counters and are not polled for
  traffic.

`lab-sw-02`'s own MAC address is not learned by `lab-sw-01`. Otherwise it
would sit on `ae0` and the `managed_mac` signal alone would make `ae0`
infrastructure, and the aggregate case would not show that a member's LLDP
neighbour is enough. `managed_mac` is still exercised by `srx-01`'s MAC
address on the uplink and by `lab-sw-01`'s MAC address on `lab-sw-02` port 1.

The aggregate case tests the rule, not a vendor: which interface a real
switch reports LLDP neighbours on, the aggregate or its members, is
hypothesis HL8 of `add-host-location`, pending on real equipment.

## Traffic counters

`srx-01` is a single capture, so its counters never change and its rates are
zero. To see rates in Compose, three octet counters of the synthetic switches
grow with time through the snmpsim `numeric` variation module, and so does
the `sysUpTime` of both switches (100 hundredths per second, from the value
the generator gives it). The traffic and the uptime are invented, and the
manifest lists them under `synthetic_variation`:

| Device | Counter | Rate | What the monitoring shows with `NETSCANNER_MONITOR_INTERVAL=60` |
|--------|---------|------|-----|
| `lab-sw-01` | `ifHCInOctets` of ge-0/0/23 (ifIndex 524) | 1 250 000 octets/s (10 Mbit/s) | observed rate, no flag |
| `lab-sw-01` | `ifHCInOctets` of ge-0/0/24 (ifIndex 525) | 250 000 octets/s (2 Mbit/s) | observed rate, no flag |
| `lab-sw-02` | `ifInOctets` of port1 (ifIndex 1), with `wrap` | 25 000 000 octets/s (200 Mbit/s) | inferred rate, `unreliable`, no `above_speed` |

All three ports are 1 Gbit/s Ethernet. `lab-sw-01` also answers
`ifCounterDiscontinuityTime` (0, an invented object listed in the manifest
under `synthetic_objects`), so its rates carry no `discontinuity_unknown`
flag. `lab-sw-02` has no `ifXTable`, so its rates do.

Why `lab-sw-02` is inferred: with a 60 s interval the speed bound is
1 Gbit/s × 60 s / 8 × 1.1 = 8.25 × 10^9 octets, larger than 2^32
(4.29 × 10^9). Over 60 s the counter grows 1.5 × 10^9 octets, so the
increment seen modulo 2^32 is 1.5 × 10^9, and adding one more wrap
(5.79 × 10^9) also fits under the bound. The number of wraps cannot be
decided, so the rate is the minimum increment (200 Mbit/s), inferred and
`unreliable`. It is never `above_speed`, because no 32-bit increment exceeds
the bound. With an interval of 38.2 s or more (where 1.125 × 10^8 × Δt ≥ 2^32)
the rate is always inferred and `unreliable`, without `above_speed`, so for
every allowed interval (60 to 3600 s).
The counter wraps every 2^32 / 25 × 10^6 ≈ 172 s, about three minutes.

How the module behaves in snmpsim 1.2.2, checked in the lab image:

- The value is `initial + rate × t`, where `t` is the time since the snmpsim
  process started. Restarting a lab container starts the counters and
  `sysUpTime` again from `initial`: the uptime goes down, so the next rate is
  an `agent_restart` gap, not a `counter_reset`.
- **A `wrap` Counter32 wraps modulo 2^32 − 1, not 2^32.** The module takes
  the value modulo its `max`, which is 2^32 − 1 (4294967295) by default: a
  counter with `initial=4294967296` answers 1, where a real counter would
  answer 0. Each simulated wrap therefore loses one octet compared with a
  real device. This does not matter for a rate, but it is not device behaviour.
- Without `wrap`, a counter stops at `max` instead of wrapping. The 64-bit
  counters of `lab-sw-01` would need centuries to reach it.
- At start snmpsim logs that its `sql` and `redis` variation modules failed
  to load. They need parameters the lab does not use; `numeric` loads and
  answers.

Unit and integration tests never depend on these counters. They use the
sequence mode of the scripted agent in `backend/tests/snmp_agent.py`.

## Synthetic sFlow

`lab-sflow` (`lab/sflow/generate.py`, standard library only) sends sFlow v5
to the `sflow` service. It runs in `lab-sw-01`'s network namespace
(`network_mode: "service:lab-sw-01"`), so its datagrams leave from 10.99.0.2,
`lab-sw-01`'s own address, without spoofing, and the receiver accepts them as
`lab-sw-01`'s once discovery has stored that device. The pattern is in
`lab/manifest.yaml` under `generators`: it is deterministic, so the tests
know every expected estimate, and after 13 regular intervals one sender
sends ten times its volume, which the deviation rule reports.

The `sflow` service joins `netscanner-lab` only with the lab override; the
generator reaches it by name, and the lab network is never published. The
interval is 60 s in the lab (300 s by default). The same module writes the
synthetic pcap files of the census and replay tests:

```sh
python lab/sflow/generate.py pcap lab-sflow.pcap --intervals 2
```

## Synthetic NetFlow v5

`lab-netflow` (`lab/sflow/netflow.py`, standard library only, the same image
as `lab-sflow` with another command) sends NetFlow v5 to the `sflow` service
from `lab-srx-01`'s namespace (`network_mode: "service:lab-srx-01"`), so its
datagrams leave from 10.99.0.13. NetFlow v5 names no exporter: the lab
assigns the NetFlow port 2055 to 10.99.0.13 (`NETSCANNER_NETFLOW_EXPORTERS`),
so the main stream is attributed to `srx-01` by its port. A probe stream of
one flow per interval goes to the sFlow port, which has no assignment; the lab
enables source attribution, and the lab network keeps the source address, so
the probe is attributed to `srx-01` by its source address.

The pattern is in `lab/manifest.yaml` under `generators`: flows that lie
inside an interval (counted, observed), one flow per interval that crosses
into the next one (apportioned, estimated), one datagram in three withheld
(lost flows), and a spike after 13 regular intervals. The active timeout is
60 s in the lab, so an interval stops being provisional two minutes after it
ends. The same module builds the decoder test datagrams and writes NetFlow
pcap files:

```sh
python lab/sflow/netflow.py pcap lab-netflow.pcap --intervals 2
```

## Regenerating the synthetic data

```sh
python lab/generate_synthetic.py
```

The generator uses only the standard library and a fixed seed, and reads
`srx-01.snmprec`. Running it again gives byte-identical files, and a test in
`scripts/tests/test_lab_generator.py` checks that, along with consistency
with `srx-01`, the confidentiality check, that `srx-01.snmprec` is never
changed and that the growing counters are exactly those of the manifest.
Never edit the synthetic `.snmprec` files by hand.

## Running the lab

```sh
docker compose -f docker-compose.yml -f docker-compose.lab.yml up -d --build
```

The collector joins `netscanner-lab` only with this file; without it no stack
creates the lab subnet (a Compose profile cannot attach a network to a
service, so the lab uses an override file). Tests do not
use Compose. They start snmpsim with `lab/snmpsim/data` on a free local port
(see `backend/tests/conftest.py`), with each device selected by its
community, which is the data file name.

## Limitations

- **snmpsim never answers `noSuchObject`.** It answers `noSuchInstance` for
  everything that does not exist, so in the lab every missing table looks
  "supported but empty". `noSuchObject`, mid-walk timeouts, error statuses,
  non-increasing OIDs and malformed datagrams are tested against the scripted
  agent in `backend/tests/snmp_agent.py`.
- **Synthetic switches do not prove vendor behaviour.** They exercise the
  code paths that real switches need, but say nothing about how a real
  Juniper or Fortinet switch answers.
- **Real data is one capture.** It cannot show changes over time, reboots or
  counter wraps. The growing counters of the synthetic switches are
  invented traffic (see [Traffic counters](#traffic-counters)).
- Delays, packet loss and agent load are not simulated by snmpsim.
- **Synthetic sFlow proves the decoder, not the agents.** The generator
  follows the sFlow v5 format as written; it says nothing about how a real
  agent fills its datagrams (see `docs/architecture.md`, sFlow validation).

## Pending hypotheses

| Id | Hypothesis | Why it stays pending |
|----|------------|----------------------|
| H1 | `lldpLocPortNum` may or may not equal `ifIndex` | `srx-01` returned no LLDP local port entries; the synthetic switch only models one possible answer |
| H2 | `ifIndex` values persist across reboots | Needs two comparable captures around a reboot; there is one capture |
| H3 | Chassis identifiers are unique and stable | One real device cannot show uniqueness or stability; HA clusters such as `srx-01`'s chassis cluster may share identifiers |
| H6 | A FortiSwitch in FortiLink mode answers SNMP on its own address, and with which tables | No managed FortiSwitch has been captured; `lab-sw-02` is synthetic and proves nothing about it |
| N1 | A device advertises its own `lldpLocChassisId` to its LLDP neighbours | `lab-sw-01` advertising `srx-01`'s identifier is synthetic: the generator copies it, so the lab proves the matching code, not the behaviour |
| N2 | The management address advertised over LLDP is one of the device's own addresses | Same reason: the lab's advertised addresses are chosen by the generator |
| N3 | A device with a networkAddress chassis id has that address among its own | `lab-ph-01`'s chassis id is invented, and no agent answers on it |
| HL8 | On Junos, LLDP neighbours of an aggregated link are reported on the members, not on `ae0` | `ae0` and its stack rows are synthetic; the lab tests the rule, not the vendor |

H4 (`noSuchObject` versus `noSuchInstance` on a column probe) and H5
(GETBULK with 25 repetitions) were confirmed for `srx-01`, the captured Juniper
firewall, on its capture date only. See [docs/vendors/README.md](../docs/vendors/README.md).

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Generate the synthetic lab switches from the anonymised srx-01 data (design D9).

Standard library only and a fixed seed: running it again gives byte-identical
files. The switches take their host MAC and IP addresses from srx-01's
ipNetToPhysicalTable and srx-01's own MAC address for the uplink and for
lab-sw-01's IP-MAC entry of srx-01, so later changes can locate hosts and
infer links across the lab. Everything else is
invented and every synthetic device says so in its sysDescr.

A few octet counters of the switches, and their sysUpTime, grow with time
through snmpsim's ``numeric`` variation module (design D11 of
add-interface-polling): the entries are written as
``<oid>|<tag>:numeric|rate=...,initial=...``, with the value the object would
otherwise have as ``initial``, so no other value of the files changes. The
manifest lists them as synthetic variation.

The forwarding cases of add-host-location (design D14) are written without
drawing any random value: a logical unit and a link aggregate on lab-sw-01,
with their interface stack rows, and further forwarding entries. Generating
without them (``location_cases=False``) gives the previous output, so a test
can check that only those lines change.

Usage: python lab/generate_synthetic.py [--data DIR]
"""

from __future__ import annotations

import argparse
import ipaddress
import random
from collections import defaultdict
from dataclasses import dataclass, replace
from pathlib import Path

SEED = 20261103
DATA = Path(__file__).resolve().parent / "snmpsim" / "data"
LAB_NET = ipaddress.IPv4Network("10.99.0.0/24")

SW1_ADDRESS = "10.99.0.2"
SW2_ADDRESS = "10.99.0.3"
SW3_ADDRESS = "10.99.0.4"  # add-topology-view D9
SW1_CHASSIS = "020000aa0100"
SW3_CHASSIS = "020000aa0600"
# Juniper enterprise, outside its product branch (sanitize-lab-device-identity D2).
SWITCH_OID = "1.3.6.1.4.1.2636.99999.2"
SW1_DESCR = (
    "Juniper Networks, Inc. lab01 Ethernet Switch, synthetic lab device "
    "(NetScanner lab), not a real capture"
)
SW3_DESCR = (
    "Juniper Networks, Inc. lab01 Ethernet Switch, synthetic lab device "
    "(NetScanner lab), not a real capture"
)
SW3_PHONES = 4
# lab-sw-03's own random values come from their own generator, so adding the
# switch leaves every value of lab-sw-01 and lab-sw-02 unchanged.
SW3_SEED = SEED + 3
SILENT_ADDRESS = "10.99.0.9"  # in the lab range, no agent answers there
EXTERNAL_NEIGHBOR_ADDRESS = "203.0.113.10"  # advertised by LLDP, outside the lab range

# Built from the prefix length: netmasks are allowed only in lab data files.
MASK_24 = str(ipaddress.IPv4Network("0.0.0.0/24").netmask)

SW1_HOSTS = 30
SW2_HOSTS = 5

# Synthetic traffic, in octets per second (design D11 of add-interface-polling).
# lab-sw-01, 1 Gbit/s ports with 64-bit counters: far below the speed, so the
# rates are observed and carry no flag. Keys are bridge port numbers.
SW1_TRAFFIC = {24: 1_250_000, 25: 250_000}  # ge-0/0/23 10 Mbit/s, ge-0/0/24 2 Mbit/s
# lab-sw-02, 1 Gbit/s ports with 32-bit counters only: 200 Mbit/s wraps every
# 2^32 / 25e6 = 172 s; with an interval of 38.2 s or more the rate is inferred
# and unreliable, never above_speed (see README).
SW2_TRAFFIC = {1: 25_000_000}  # port1
# sysUpTime grows 100 hundredths per second, so restarting a lab container is
# seen as an agent restart (the uptime goes down), not as a counter reset.
UPTIME_RATE = 100
SILENT_MAC = "020000aa0900"  # invented: the silent address has no device behind it
# lab-ph-01 chassis id, subtype networkAddress: family 1 (IPv4), then 10.99.0.9.
PH_CHASSIS = "01" + ipaddress.IPv4Address(SILENT_ADDRESS).packed.hex()


# add-host-location D14 and D16, lab-sw-01, all written with fixed values:
# - the logical unit ge-0/0/23.0 (propVirtual) over ge-0/0/23 (ifIndex 524),
#   which bridge port 24 points to, as Junos bridge ports point to units;
# - the link aggregate ae0 (ieee8023adLag) over ge-0/0/24 and ge-0/0/25
#   (ifIndex 525 and 526), which bridge port 25 points to; bridge port 26 is
#   removed, because a member is not a bridge port of its own.
SW1_UNIT = 550
SW1_AE0 = 560
IF_TYPE_PROP_VIRTUAL = 53
IF_TYPE_LAG = 161
SW1_AE0_MAC = "020000aa01e0"  # invented, outside the 020000aa01xx port range
SW1_EXTRA_HOSTS = 2  # srx-01 ARP hosts learned only on the uplink
IF_STACK_STATUS = "1.3.6.1.2.1.31.1.2.1.3"
ACTIVE = 1


# --- Reading srx-01 ---------------------------------------------------------


@dataclass(frozen=True)
class Host:
    if_index: int
    ip: str
    mac: str  # 12 hex digits


@dataclass(frozen=True)
class SrxLldp:
    """srx-01's own LLDP identity, advertised as lab-sw-01's uplink neighbour."""

    chassis_subtype: int
    chassis_id: str  # hex digits, as in the capture
    sys_name: str
    sys_desc: str
    port_id: str  # ifName of the interface holding the management address


@dataclass(frozen=True)
class Srx:
    management_address: str
    mac: str
    hosts_by_interface: dict[int, list[Host]]
    lldp: SrxLldp


LLDP_LOC = "1.0.8802.1.1.2.1.3"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1."


def read_srx(path: Path) -> Srx:
    own: list[str] = []
    if_index_of: dict[str, int] = {}
    phys: dict[int, str] = {}
    names: dict[int, str] = {}
    local: dict[str, str] = {}
    hosts: dict[int, list[Host]] = defaultdict(list)
    for line in path.read_text(encoding="utf-8").splitlines():
        oid, _tag, value = line.split("|", 2)
        if oid in (f"{LLDP_LOC}.1.0", f"{LLDP_LOC}.2.0", f"{LLDP_LOC}.3.0", f"{LLDP_LOC}.4.0"):
            local[oid] = value
        elif oid.startswith(IF_NAME):
            names[int(oid[len(IF_NAME) :])] = value
        elif oid.startswith("1.3.6.1.2.1.4.20.1.1."):
            own.append(value)
        elif oid.startswith("1.3.6.1.2.1.4.20.1.2."):
            if_index_of[oid[len("1.3.6.1.2.1.4.20.1.2.") :]] = int(value)
        elif oid.startswith("1.3.6.1.2.1.2.2.1.6.") and len(value) == 12:
            phys[int(oid.rsplit(".", 1)[1])] = value.lower()
        elif oid.startswith("1.3.6.1.2.1.4.35.1.4.") and len(value) == 12:
            parts = oid.split(".")
            if_index, kind, length = int(parts[10]), parts[11], int(parts[12])
            if kind == "1" and length == 4:  # IPv4 entries
                hosts[if_index].append(Host(if_index, ".".join(parts[13:17]), value.lower()))
    # Management address: the lowest own address in the lab range whose
    # interface has a 6-byte physical address.
    candidates = sorted(
        (ipaddress.IPv4Address(a), if_index_of[a])
        for a in own
        if ipaddress.IPv4Address(a) in LAB_NET and if_index_of.get(a) in phys
    )
    if not candidates:
        raise SystemExit("srx-01 has no own lab address with a physical address")
    address, if_index = candidates[0]
    lldp = SrxLldp(
        chassis_subtype=int(local[f"{LLDP_LOC}.1.0"]),
        chassis_id=local[f"{LLDP_LOC}.2.0"].lower(),
        sys_name=local[f"{LLDP_LOC}.3.0"],
        sys_desc=local[f"{LLDP_LOC}.4.0"],
        port_id=names[if_index],
    )
    return Srx(str(address), phys[if_index], dict(hosts), lldp)


def pick_hosts(srx: Srx, rng: random.Random) -> tuple[list[Host], list[Host]]:
    """Hosts for each switch from the two interfaces with most IP-MAC entries."""
    ranked = sorted(srx.hosts_by_interface, key=lambda i: (-len(srx.hosts_by_interface[i]), i))
    seen = {srx.mac}
    chosen = []
    for if_index, count in ((ranked[0], SW1_HOSTS), (ranked[1], SW2_HOSTS)):
        pool = [h for h in srx.hosts_by_interface[if_index] if h.mac not in seen]
        unique = list({h.mac: h for h in pool}.values())
        picked = sorted(rng.sample(unique, count), key=lambda h: ipaddress.IPv4Address(h.ip))
        seen.update(h.mac for h in picked)
        chosen.append(picked)
    return chosen[0], chosen[1]


def extra_hosts(srx: Srx, used: list[Host]) -> list[Host]:
    """Further hosts for the uplink-only case, chosen without random values:
    the lowest addresses of the busiest srx-01 interface not used elsewhere."""
    busiest = min(srx.hosts_by_interface, key=lambda i: (-len(srx.hosts_by_interface[i]), i))
    seen = {srx.mac} | {h.mac for h in used}
    pool = [
        h
        for h in srx.hosts_by_interface[busiest]
        if h.mac not in seen and not int(h.mac[:2], 16) & 1  # unicast only
    ]
    unique = list({h.mac: h for h in pool}.values())
    return sorted(unique, key=lambda h: ipaddress.IPv4Address(h.ip))[:SW1_EXTRA_HOSTS]


# --- Writing snmprec --------------------------------------------------------


class Records:
    def __init__(self) -> None:
        self.lines: dict[str, str] = {}

    def add(self, oid: str, tag: str, value: object) -> None:
        if oid in self.lines:
            raise ValueError(f"duplicate OID {oid}")
        self.lines[oid] = f"{oid}|{tag}|{value}"

    def write(self, path: Path) -> None:
        ordered = sorted(self.lines, key=lambda o: tuple(int(p) for p in o.split(".")))
        text = "\n".join(self.lines[o] for o in ordered) + "\n"
        path.write_bytes(text.encode("utf-8"))


def mac_index(mac: str) -> str:
    return ".".join(str(int(mac[i : i + 2], 16)) for i in range(0, 12, 2))


def octets_index(text: str) -> str:
    """Length-prefixed OCTET STRING index."""
    raw = text.encode()
    return ".".join([str(len(raw)), *(str(b) for b in raw)])


def system(r: Records, descr: str, object_id: str, name: str, uptime: int) -> None:
    r.add("1.3.6.1.2.1.1.1.0", "4", descr)
    r.add("1.3.6.1.2.1.1.2.0", "6", object_id)
    r.add("1.3.6.1.2.1.1.3.0", *numeric("67", uptime, UPTIME_RATE, wrap=False))
    r.add("1.3.6.1.2.1.1.5.0", "4", name)
    r.add("1.3.6.1.2.1.1.7.0", "2", 6)


@dataclass(frozen=True)
class Port:
    if_index: int
    bridge_port: int
    name: str
    descr: str
    mac: str
    oper_up: bool
    speed: int  # bit/s


def numeric(tag: str, initial: int, rate: int | None, *, wrap: bool) -> tuple[str, str]:
    """A value growing at ``rate`` per second from ``initial`` (snmpsim ``numeric``):
    octets for a counter, hundredths of a second for sysUpTime.

    Without a rate, the plain constant value. ``wrap`` makes a Counter32 wrap
    (modulo 2^32 - 1 in snmpsim 1.2.2, see lab/README.md) instead of stopping.
    """
    if rate is None:
        return tag, str(initial)
    options = f"rate={rate},initial={initial}" + (",wrap=1" if wrap else "")
    return f"{tag}:numeric", options


def interfaces(
    r: Records,
    ports: list[Port],
    rng: random.Random,
    *,
    x_table: bool,
    traffic: dict[int, int] | None = None,
) -> None:
    """ifTable (and ifXTable) rows; ``traffic`` maps an ifIndex to its inbound
    rate, on ifHCInOctets with ``x_table`` and on ifInOctets otherwise."""
    base = "1.3.6.1.2.1.2.2.1"
    traffic = traffic or {}
    for p in ports:
        i = p.if_index
        rate = traffic.get(i)
        r.add(f"{base}.1.{i}", "2", i)
        r.add(f"{base}.2.{i}", "4", p.descr)
        r.add(f"{base}.3.{i}", "2", 6)
        r.add(f"{base}.4.{i}", "2", 1514)
        r.add(f"{base}.5.{i}", "66", min(p.speed, 4294967295))
        r.add(f"{base}.6.{i}", "4x", p.mac)
        r.add(f"{base}.7.{i}", "2", 1)
        r.add(f"{base}.8.{i}", "2", 1 if p.oper_up else 2)
        r.add(f"{base}.9.{i}", "67", rng.randrange(0, 10_000_000))
        in_octets, out_octets = rng.randrange(0, 2**40), rng.randrange(0, 2**40)
        r.add(
            f"{base}.10.{i}",
            *numeric("65", in_octets % 2**32, None if x_table else rate, wrap=True),
        )
        r.add(f"{base}.11.{i}", "65", rng.randrange(0, 2**32))
        r.add(f"{base}.14.{i}", "65", rng.randrange(0, 100))
        r.add(f"{base}.16.{i}", "65", out_octets % 2**32)
        r.add(f"{base}.17.{i}", "65", rng.randrange(0, 2**32))
        r.add(f"{base}.20.{i}", "65", 0)
        if x_table:
            ext = "1.3.6.1.2.1.31.1.1.1"
            r.add(f"{ext}.1.{i}", "4", p.name)
            r.add(f"{ext}.6.{i}", *numeric("70", in_octets, rate, wrap=False))
            r.add(f"{ext}.10.{i}", "70", out_octets)
            r.add(f"{ext}.15.{i}", "66", p.speed // 1_000_000)
            r.add(f"{ext}.18.{i}", "4", "")
            # ifCounterDiscontinuityTime: no discontinuity since the agent started,
            # so the rates of the switch carry no discontinuity_unknown flag.
            r.add(f"{ext}.19.{i}", "67", 0)


def fixed_interface(
    r: Records, if_index: int, name: str, if_type: int, mac: str, speed: int
) -> None:
    """ifTable and ifXTable rows of an interface written with fixed values and
    no random value: the same columns as ``interfaces``, constant counters."""
    base = "1.3.6.1.2.1.2.2.1"
    ext = "1.3.6.1.2.1.31.1.1.1"
    i = if_index
    r.add(f"{base}.1.{i}", "2", i)
    r.add(f"{base}.2.{i}", "4", name)
    r.add(f"{base}.3.{i}", "2", if_type)
    r.add(f"{base}.4.{i}", "2", 1514)
    r.add(f"{base}.5.{i}", "66", min(speed, 4294967295))
    r.add(f"{base}.6.{i}", "4x", mac)
    r.add(f"{base}.7.{i}", "2", 1)
    r.add(f"{base}.8.{i}", "2", 1)
    r.add(f"{base}.9.{i}", "67", 0)
    for column in (10, 11, 14, 16, 17, 20):
        r.add(f"{base}.{column}.{i}", "65", 0)
    r.add(f"{ext}.1.{i}", "4", name)
    r.add(f"{ext}.6.{i}", "70", 0)
    r.add(f"{ext}.10.{i}", "70", 0)
    r.add(f"{ext}.15.{i}", "66", speed // 1_000_000)
    r.add(f"{ext}.18.{i}", "4", "")
    r.add(f"{ext}.19.{i}", "67", 0)


def if_stack(r: Records, rows: list[tuple[int, int]]) -> None:
    """ifStackTable rows (higher layer, lower layer), all active."""
    for higher, lower in rows:
        r.add(f"{IF_STACK_STATUS}.{higher}.{lower}", "2", ACTIVE)


def address(r: Records, ip: str, if_index: int, mask: str) -> None:
    r.add(f"1.3.6.1.2.1.4.20.1.1.{ip}", "64", ip)
    r.add(f"1.3.6.1.2.1.4.20.1.2.{ip}", "2", if_index)
    r.add(f"1.3.6.1.2.1.4.20.1.3.{ip}", "64", mask)


def bridge_base(r: Records, bridge_mac: str, ports: list[Port]) -> None:
    r.add("1.3.6.1.2.1.17.1.1.0", "4x", bridge_mac)
    r.add("1.3.6.1.2.1.17.1.2.0", "2", len(ports))
    r.add("1.3.6.1.2.1.17.1.3.0", "2", 2)  # transparent-only
    for p in ports:
        r.add(f"1.3.6.1.2.1.17.1.4.1.1.{p.bridge_port}", "2", p.bridge_port)
        r.add(f"1.3.6.1.2.1.17.1.4.1.2.{p.bridge_port}", "2", p.if_index)


# --- lab-sw-01 --------------------------------------------------------------

LEARNED, SELF, MGMT = 3, 4, 5
# Q-BRIDGE: FDB ids are not VLAN ids; dot1qVlanFdbId maps one to the other.
SW1_VLANS = {10: ("users", 3), 20: ("servers", 4)}


@dataclass(frozen=True)
class Neighbor:
    """One LLDP remote entry of lab-sw-01 (lldpRemTable and lldpRemManAddrTable)."""

    port: Port
    index: int
    chassis_subtype: int
    chassis: str  # hex digits
    port_id: str
    name: str
    capabilities: str  # hex digits of LldpSystemCapabilitiesMap
    management_address: str | None
    descr: str | None = None


def lldp_local(r: Records, chassis: str, name: str, ports: list[Port]) -> None:
    """LLDP local data: MAC chassis id, and port ids of subtype interfaceName (5)."""
    r.add("1.0.8802.1.1.2.1.3.1.0", "2", 4)
    r.add("1.0.8802.1.1.2.1.3.2.0", "4x", chassis)
    r.add("1.0.8802.1.1.2.1.3.3.0", "4", name)
    for p in ports:
        n = p.bridge_port
        r.add(f"1.0.8802.1.1.2.1.3.7.1.2.{n}", "2", 5)
        r.add(f"1.0.8802.1.1.2.1.3.7.1.3.{n}", "4", p.name)
        r.add(f"1.0.8802.1.1.2.1.3.7.1.4.{n}", "4", p.descr)


def lldp_remote(r: Records, neighbors: list[Neighbor]) -> None:
    """lldpRemTable rows and, when advertised, an lldpRemManAddrTable row each."""
    rem = "1.0.8802.1.1.2.1.4.1.1"
    for n in neighbors:
        key = f"0.{n.port.bridge_port}.{n.index}"
        r.add(f"{rem}.4.{key}", "2", n.chassis_subtype)
        r.add(f"{rem}.5.{key}", "4x", n.chassis)
        r.add(f"{rem}.6.{key}", "2", 5)  # port id subtype interfaceName
        r.add(f"{rem}.7.{key}", "4", n.port_id)
        r.add(f"{rem}.8.{key}", "4", n.port_id)
        r.add(f"{rem}.9.{key}", "4", n.name)
        r.add(f"{rem}.10.{key}", "4", n.descr or f"{n.name}, synthetic lab device")
        r.add(f"{rem}.11.{key}", "4x", n.capabilities)
        r.add(f"{rem}.12.{key}", "4x", n.capabilities)
        if n.management_address is not None:
            man = f"1.0.8802.1.1.2.1.4.2.1.3.{key}.1.4.{n.management_address}"
            r.add(man, "2", 2)  # lldpRemManAddrIfSubtype ifIndex


def lab_sw_01(
    srx: Srx,
    hosts: list[Host],
    rng: random.Random,
    *,
    sw2_hosts: list[Host] | None = None,
    location_cases: bool = True,
) -> Records:
    r = Records()
    system(r, SW1_DESCR, SWITCH_OID, "lab-sw-01", rng.randrange(10_000_000, 900_000_000))
    # Bridge port n is ifIndex 500 + n and LLDP port number n: neither equals
    # the ifIndex, as on real switches (hypothesis H1 stays open).
    ports = [
        Port(500 + n, n, f"ge-0/0/{n - 1}", f"ge-0/0/{n - 1}", f"020000aa01{n:02x}", True, 10**9)
        for n in range(1, 27)
    ]
    irb = Port(600, 0, "irb.0", "irb.0", "020000aa0100", True, 10**9)
    traffic = {
        p.if_index: SW1_TRAFFIC[p.bridge_port] for p in ports if p.bridge_port in SW1_TRAFFIC
    }
    interfaces(r, [*ports, irb], rng, x_table=True, traffic=traffic)
    address(r, SW1_ADDRESS, irb.if_index, MASK_24)

    uplink, to_sw2 = ports[23], ports[24]  # ge-0/0/23 to srx-01, ge-0/0/24 to lab-sw-02
    to_sw3 = ports[22]  # ge-0/0/22 to lab-sw-03
    if location_cases:
        member = ports[25]  # ge-0/0/25, the second member of ae0
        fixed_interface(r, SW1_UNIT, f"{uplink.name}.0", IF_TYPE_PROP_VIRTUAL, uplink.mac, 10**9)
        fixed_interface(r, SW1_AE0, "ae0", IF_TYPE_LAG, SW1_AE0_MAC, 2 * 10**9)
        # Rows with layer 0 mark the top and bottom of each stack, as agents
        # list them; the walk ignores the first and ends at the second.
        if_stack(
            r,
            [
                (0, SW1_UNIT),
                (SW1_UNIT, uplink.if_index),
                (uplink.if_index, 0),
                (0, SW1_AE0),
                (SW1_AE0, to_sw2.if_index),
                (SW1_AE0, member.if_index),
                (to_sw2.if_index, 0),
                (member.if_index, 0),
            ],
        )
        points_to = {uplink.bridge_port: SW1_UNIT, to_sw2.bridge_port: SW1_AE0}
        bridge_ports = [
            replace(p, if_index=points_to.get(p.bridge_port, p.if_index))
            for p in ports
            if p is not member
        ]
    else:
        bridge_ports = ports
    bridge_base(r, SW1_CHASSIS, bridge_ports)
    lldp_local(r, SW1_CHASSIS, "lab-sw-01", ports)
    # Remote entries (one-sided views: none of these devices reports lab-sw-01):
    # - lab-sw-02, which has no LLDP-MIB of its own;
    # - lab-ap-01, advertising a management address outside the lab;
    # - srx-01 on the uplink, with its own LLDP identity read from its capture,
    #   so a neighbour can be matched to a device by chassis identifier;
    # - lab-ph-01, advertising the address where no agent answers, and identified
    #   as IP phones often are: a chassis id of subtype networkAddress (5), the
    #   IANA family octet 1 (IPv4) followed by that address (invented);
    # - lab-cam-01, advertising no management address at all.
    # - lab-sw-03, which reports lab-sw-01 back (add-topology-view).
    # Capabilities follow LldpSystemCapabilitiesMap, bit 0 being the most
    # significant bit: 20 bridge, 10 wlanAccessPoint, 08 router, 04 telephone,
    # 01 stationOnly.
    lldp = srx.lldp
    neighbors = [
        Neighbor(to_sw2, 1, 4, "020000aa0200", "port1", "lab-sw-02", "20", SW2_ADDRESS),
        Neighbor(
            ports[19], 2, 4, "020000aa0300", "eth0", "lab-ap-01", "10", EXTERNAL_NEIGHBOR_ADDRESS
        ),
        Neighbor(
            uplink,
            3,
            lldp.chassis_subtype,
            lldp.chassis_id,
            lldp.port_id,
            lldp.sys_name,
            "08",
            srx.management_address,
            descr=lldp.sys_desc,
        ),
        Neighbor(ports[5], 4, 5, PH_CHASSIS, "eth0", "lab-ph-01", "04", SILENT_ADDRESS),
        Neighbor(ports[6], 5, 4, "020000aa0500", "eth0", "lab-cam-01", "01", None),
        # lab-sw-03 reports lab-sw-01 back on ge-0/0/0 with this port's id: a
        # mutual report with coherent ports (add-topology-view D9).
        Neighbor(to_sw3, 6, 4, SW3_CHASSIS, "ge-0/0/0", "lab-sw-03", "20", SW3_ADDRESS, SW3_DESCR),
    ]
    lldp_remote(r, neighbors)

    # Q-BRIDGE: VLANs and their FDB ids.
    for vlan, (name, fdb) in SW1_VLANS.items():
        r.add(f"1.3.6.1.2.1.17.7.1.4.2.1.3.0.{vlan}", "66", fdb)
        r.add(f"1.3.6.1.2.1.17.7.1.4.3.1.1.{vlan}", "4", name)
    fdb_users, fdb_servers = SW1_VLANS[10][1], SW1_VLANS[20][1]
    entries: list[tuple[int, str, int, int]] = []
    for i, host in enumerate(hosts):
        fdb = fdb_users if i % 3 else fdb_servers
        entries.append((fdb, host.mac, ports[i % 20].bridge_port, LEARNED))
    for fdb in (fdb_users, fdb_servers):
        entries.append((fdb, srx.mac, uplink.bridge_port, LEARNED))
        if not location_cases:
            entries.append((fdb, "020000aa0200", to_sw2.bridge_port, LEARNED))
        entries.append((fdb, "020000aa0100", 0, MGMT))  # the switch's own management MAC
    if location_cases:
        # add-host-location D14. lab-sw-02's own MAC address is not learned on
        # ae0, so ae0's only role signals come from the LLDP entry on its
        # member ge-0/0/24, and the aggregate rule is tested on its own.
        # - lab-sw-02's hosts behind ae0: direct on lab-sw-02, seen on an uplink;
        entries += [(fdb_users, h.mac, to_sw2.bridge_port, LEARNED) for h in sw2_hosts or []]
        # - two srx-01 ARP hosts only on the uplink (bridge port 24, ge-0/0/23.0);
        entries += [
            (fdb_users, h.mac, uplink.bridge_port, LEARNED)
            for h in extra_hosts(srx, [*hosts, *(sw2_hosts or [])])
        ]
        # - the first host, in VLAN 20 on ge-0/0/0, also in VLAN 10 on ge-0/0/21.
        entries.append((fdb_users, hosts[0].mac, ports[21].bridge_port, LEARNED))
    for p in (uplink, to_sw2):
        entries.append((fdb_users, p.mac, p.bridge_port, SELF))
    fdb_base = "1.3.6.1.2.1.17.7.1.2.2.1"
    for fdb, mac, port, status in entries:
        key = f"{fdb}.{mac_index(mac)}"
        r.add(f"{fdb_base}.2.{key}", "2", port)
        r.add(f"{fdb_base}.3.{key}", "2", status)

    # A small ipNetToPhysicalTable on irb.0, so that IP-MAC following reaches
    # lab addresses: srx-01 (its management address and MAC), lab-sw-02 (its
    # internal MAC) and the silent address (an invented MAC). No random values,
    # so the rest of the file does not change with it.
    for ip, mac in sw1_ip_mac(srx):
        key = f"{irb.if_index}.1.4.{ip}"
        r.add(f"1.3.6.1.2.1.4.35.1.4.{key}", "4x", mac)
        r.add(f"1.3.6.1.2.1.4.35.1.6.{key}", "2", 3)  # dynamic
        r.add(f"1.3.6.1.2.1.4.35.1.7.{key}", "2", 1)  # reachable
    return r


def sw1_ip_mac(srx: Srx) -> list[tuple[str, str]]:
    """IP-MAC entries of lab-sw-01, in address order."""
    entries = [
        (srx.management_address, srx.mac),
        (SW2_ADDRESS, "020000aa0200"),
        (SILENT_ADDRESS, SILENT_MAC),
    ]
    return sorted(entries, key=lambda e: ipaddress.IPv4Address(e[0]))


# --- lab-sw-02 --------------------------------------------------------------


def lab_sw_02(hosts: list[Host], rng: random.Random) -> Records:
    r = Records()
    system(
        r,
        "lab02 synthetic lab device (NetScanner lab), not a real capture",
        "1.3.6.1.4.1.12356.99999.1",  # Fortinet enterprise, not a product (D2)
        "lab-sw-02",
        rng.randrange(10_000_000, 900_000_000),
    )
    # No LLDP-MIB and no ifXTable: 32-bit counters only. Bridge port = ifIndex.
    ports = [
        Port(n, n, f"port{n}", f"port{n}", f"020000aa02{n:02x}", n <= 10, 10**9)
        for n in range(1, 25)
    ]
    internal = Port(30, 0, "internal", "internal", "020000aa0200", True, 10**9)
    traffic = {
        p.if_index: SW2_TRAFFIC[p.bridge_port] for p in ports if p.bridge_port in SW2_TRAFFIC
    }
    interfaces(r, [*ports, internal], rng, x_table=False, traffic=traffic)
    address(r, SW2_ADDRESS, internal.if_index, MASK_24)
    bridge_base(r, "020000aa0200", ports)
    # dot1dTpFdbTable: lab-sw-01 on port1, a few hosts, one self entry.
    entries = [("020000aa0100", 1, LEARNED), (ports[0].mac, 1, SELF)]
    entries += [(h.mac, 2 + i, LEARNED) for i, h in enumerate(hosts)]
    base = "1.3.6.1.2.1.17.4.3.1"
    for mac, port, status in entries:
        key = mac_index(mac)
        r.add(f"{base}.1.{key}", "4x", mac)
        r.add(f"{base}.2.{key}", "2", port)
        r.add(f"{base}.3.{key}", "2", status)
    # ipNetToMediaTable with the hosts; ipNetToPhysicalTable is left without
    # rows (snmpsim then answers noSuchInstance: supported but empty).
    for h in hosts:
        media = f"1.3.6.1.2.1.4.22.1.{{}}.{internal.if_index}.{h.ip}"
        r.add(media.format(1), "2", internal.if_index)
        r.add(media.format(2), "4x", h.mac)
        r.add(media.format(3), "64", h.ip)
        r.add(media.format(4), "2", 3)
    return r


# --- lab-sw-03 --------------------------------------------------------------


def lab_sw_03(rng: random.Random) -> Records:
    """A second access switch with LLDP (add-topology-view D9).

    It reports lab-sw-01 back with coherent ports (a confirmed link),
    lab-ap-01 with the same chassis id that lab-sw-01 sees (a neighbour of two
    switches) and four phones without management address (a group). No FDB
    and no IP-MAC table: it only models what the topology needs.
    """
    r = Records()
    system(r, SW3_DESCR, SWITCH_OID, "lab-sw-03", rng.randrange(10_000_000, 900_000_000))
    ports = [
        Port(700 + n, n, f"ge-0/0/{n - 1}", f"ge-0/0/{n - 1}", f"020000aa06{n:02x}", True, 10**9)
        for n in range(1, 13)
    ]
    irb = Port(800, 0, "irb.0", "irb.0", SW3_CHASSIS, True, 10**9)
    interfaces(r, [*ports, irb], rng, x_table=True)
    address(r, SW3_ADDRESS, irb.if_index, MASK_24)
    bridge_base(r, SW3_CHASSIS, ports)
    lldp_local(r, SW3_CHASSIS, "lab-sw-03", ports)
    # Phones advertise bridge and telephone (24), as phones with a PC port do.
    phones = [
        Neighbor(
            ports[2 + i], 3 + i, 4, f"020000aa07{2 + i:02x}", "eth0", f"lab-ph-0{2 + i}", "24", None
        )
        for i in range(SW3_PHONES)
    ]
    lldp_remote(
        r,
        [
            Neighbor(
                ports[0], 1, 4, SW1_CHASSIS, "ge-0/0/22", "lab-sw-01", "20", SW1_ADDRESS, SW1_DESCR
            ),
            Neighbor(
                ports[1], 2, 4, "020000aa0300", "eth0", "lab-ap-01", "10", EXTERNAL_NEIGHBOR_ADDRESS
            ),
            *phones,
        ],
    )
    return r


def generate(data: Path, *, location_cases: bool = True) -> list[Path]:
    """Write the synthetic switches; ``location_cases=False`` leaves out the
    add-host-location cases and gives the output from before that change."""
    rng = random.Random(SEED)  # noqa: S311 - reproducible lab data, not a secret
    srx = read_srx(data / "srx-01.snmprec")
    sw1_hosts, sw2_hosts = pick_hosts(srx, rng)
    sw1 = lab_sw_01(srx, sw1_hosts, rng, sw2_hosts=sw2_hosts, location_cases=location_cases)
    outputs = []
    for name, records in (
        ("lab-sw-01", sw1),
        ("lab-sw-02", lab_sw_02(sw2_hosts, rng)),
        ("lab-sw-03", lab_sw_03(random.Random(SW3_SEED))),  # noqa: S311 - lab data
    ):
        path = data / f"{name}.snmprec"
        records.write(path)
        outputs.append(path)
    return outputs


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--data", type=Path, default=DATA)
    args = parser.parse_args(argv)
    for path in generate(args.data):
        print(f"wrote {path.name}")


if __name__ == "__main__":
    main()

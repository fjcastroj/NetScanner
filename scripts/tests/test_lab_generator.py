# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Tests for lab/generate_synthetic.py: reproducible, consistent and confidential."""

from __future__ import annotations

import hashlib
import io
import random
import shutil
import sys
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "lab"))

import generate_synthetic as gen  # noqa: E402

import check_confidentiality as cc  # noqa: E402

DATA = REPO / "lab" / "snmpsim" / "data"
OUTPUTS = ("lab-sw-01.snmprec", "lab-sw-02.snmprec", "lab-sw-03.snmprec")
MANIFEST = REPO / "lab" / "manifest.yaml"
UPTIME = "1.3.6.1.2.1.1.3.0"
DISCONTINUITY = "1.3.6.1.2.1.31.1.1.1.19"
# SHA-256 of the anonymised srx-01 capture as reviewed, with its synthetic identity
# (sanitize-lab-device-identity); it is never regenerated.
SRX01_SHA256 = "fe968c2293d262d7c6a2eae740a7bae129190b2a3f86dbc8dbdbfd5407ce4b2d"


@pytest.fixture
def lab_copy(tmp_path: Path) -> Path:
    """A copy of the lab data folder at its repository path, with srx-01 only."""
    data = tmp_path / "lab" / "snmpsim" / "data"
    data.mkdir(parents=True)
    shutil.copy(DATA / "srx-01.snmprec", data)
    return data


def records(path: Path) -> dict[str, tuple[str, str]]:
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        oid, tag, value = line.split("|", 2)
        out[oid] = (tag, value)
    return out


def test_generator_is_reproducible(lab_copy: Path) -> None:
    gen.generate(lab_copy)
    first = {name: (lab_copy / name).read_bytes() for name in OUTPUTS}
    gen.generate(lab_copy)
    assert {name: (lab_copy / name).read_bytes() for name in OUTPUTS} == first
    # The committed files are the generator's current output.
    assert {name: (DATA / name).read_bytes() for name in OUTPUTS} == first


def test_output_passes_the_confidentiality_check(lab_copy: Path) -> None:
    gen.generate(lab_copy)
    root = lab_copy.parents[2]
    files = [f"lab/snmpsim/data/{name}" for name in OUTPUTS]
    out, err = io.StringIO(), io.StringIO()
    code = cc.run(
        root,
        files,
        check_stale=False,
        terms_path=root / cc.TERMS_FILE,
        allowlist_path=root / cc.ALLOWLIST_FILE,
        out=out,
        err=err,
    )
    assert code == 0, out.getvalue()


def test_switches_are_consistent_with_srx01() -> None:
    srx = gen.read_srx(DATA / "srx-01.snmprec")
    srx_macs = {h.mac for hosts in srx.hosts_by_interface.values() for h in hosts}
    srx_ips = {h.ip for hosts in srx.hosts_by_interface.values() for h in hosts}
    sw1, sw2, _ = (records(DATA / name) for name in OUTPUTS)

    # FDB of lab-sw-01: learned entries are srx-01's hosts and srx-01 itself
    # (uplink); the rest are the switch's own self/mgmt entries. lab-sw-02's
    # MAC address is not learned (add-host-location D14).
    learned_macs = {mac for mac, _ in sw1_fdb(sw1, status="3")}
    assert srx.mac in learned_macs and "020000aa0200" not in learned_macs
    hosts = learned_macs - {srx.mac}
    assert len(hosts) == gen.SW1_HOSTS + gen.SW2_HOSTS + gen.SW1_EXTRA_HOSTS
    assert hosts <= srx_macs

    # LLDP neighbours: lab-sw-02 advertises lab-sw-02's own address, srx-01 its
    # management address, lab-ph-01 the silent address, lab-ap-01 an external one.
    man = [o for o in sw1 if o.startswith("1.0.8802.1.1.2.1.4.2.1.3.")]
    advertised = {".".join(o.split(".")[-4:]) for o in man}
    assert advertised == {
        gen.SW2_ADDRESS,
        gen.EXTERNAL_NEIGHBOR_ADDRESS,
        srx.management_address,
        gen.SILENT_ADDRESS,
        gen.SW3_ADDRESS,
    }
    assert sw2[f"1.3.6.1.2.1.4.20.1.1.{gen.SW2_ADDRESS}"] == ("64", gen.SW2_ADDRESS)

    # lab-sw-02: no LLDP-MIB, no ifXTable, hosts with srx-01's MAC and IP pairs.
    assert not any(o.startswith(("1.0.8802.", "1.3.6.1.2.1.31.")) for o in sw2)
    media = {
        ".".join(o.split(".")[-4:]): v
        for o, (_, v) in sw2.items()
        if o.startswith("1.3.6.1.2.1.4.22.1.2.")
    }
    assert len(media) == gen.SW2_HOSTS and set(media) <= srx_ips
    pairs = {(h.ip, h.mac) for hosts in srx.hosts_by_interface.values() for h in hosts}
    assert set(media.items()) <= pairs

    # lab-sw-01's IP-MAC table: srx-01, lab-sw-02 and the silent address, all in the lab.
    ip_mac = {
        ".".join(o.split(".")[-4:]): v
        for o, (_, v) in sw1.items()
        if o.startswith("1.3.6.1.2.1.4.35.1.4.")
    }
    assert ip_mac == {
        srx.management_address: srx.mac,
        gen.SW2_ADDRESS: "020000aa0200",
        gen.SILENT_ADDRESS: gen.SILENT_MAC,
    }
    assert gen.SILENT_MAC not in srx_macs | learned_macs

    # Every lab address is distinct and no device holds the silent one.
    used = {srx.management_address, gen.SW1_ADDRESS, gen.SW2_ADDRESS}
    assert len(used) == 3 and gen.SILENT_ADDRESS not in used | srx_ips


Q_FDB = "1.3.6.1.2.1.17.7.1.2.2.1"
D_FDB = "1.3.6.1.2.1.17.4.3.1"
BASE_PORT_IF_INDEX = "1.3.6.1.2.1.17.1.4.1.2"
IF_STACK = "1.3.6.1.2.1.31.1.2.1.3"
IF_TYPE = "1.3.6.1.2.1.2.2.1.3"
IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"


def index_mac(octets: list[str]) -> str:
    return "".join(f"{int(o):02x}" for o in octets)


def sw1_fdb(sw1: dict[str, tuple[str, str]], status: str | None = None) -> set[tuple[str, int]]:
    """(MAC address, filtering database) of lab-sw-01's dot1qTpFdbTable entries."""
    out = set()
    for oid, (_, value) in sw1.items():
        if oid.startswith(f"{Q_FDB}.3.") and (status is None or value == status):
            parts = oid[len(Q_FDB) + 3 :].split(".")
            out.add((index_mac(parts[1:]), int(parts[0])))
    return out


def sw1_learned(sw1: dict[str, tuple[str, str]]) -> dict[tuple[str, int], int]:
    """(MAC address, filtering database) -> bridge port of the learned entries."""
    return {
        (mac, fdb): int(sw1[f"{Q_FDB}.2.{fdb}.{gen.mac_index(mac)}"][1])
        for mac, fdb in sw1_fdb(sw1, status="3")
    }


def lab_hosts() -> tuple[gen.Srx, list[gen.Host], list[gen.Host], list[gen.Host]]:
    """srx-01 and the hosts the generator gives each case, drawn as it does."""
    srx = gen.read_srx(DATA / "srx-01.snmprec")
    sw1_hosts, sw2_hosts = gen.pick_hosts(srx, random.Random(gen.SEED))
    return srx, sw1_hosts, sw2_hosts, gen.extra_hosts(srx, [*sw1_hosts, *sw2_hosts])


REM = "1.0.8802.1.1.2.1.4.1.1"
MAN_ADDR = "1.0.8802.1.1.2.1.4.2.1.3"
# LldpSystemCapabilitiesMap, bit 0 being the most significant bit of the first octet.
LLDP_CAPABILITIES = (
    "other",
    "repeater",
    "bridge",
    "wlanAccessPoint",
    "router",
    "telephone",
    "docsisCableDevice",
    "stationOnly",
)


def lldp_neighbors(sw1: dict[str, tuple[str, str]]) -> dict[str, dict[str, str]]:
    """lab-sw-01's remote entries by system name: column number -> value, and key."""
    by_key: dict[str, dict[str, str]] = {}
    for oid, (_, value) in sw1.items():
        if oid.startswith(f"{REM}."):
            column, key = oid[len(REM) + 1 :].split(".", 1)
            by_key.setdefault(key, {"key": key})[column] = value
    return {entry["9"]: entry for entry in by_key.values()}


def decode_capabilities(value: str) -> list[str]:
    bits = int(value, 16)
    width = len(value) * 4
    return [name for i, name in enumerate(LLDP_CAPABILITIES) if bits >> (width - 1 - i) & 1]


def test_lldp_neighbours_of_lab_sw_01() -> None:
    srx = gen.read_srx(DATA / "srx-01.snmprec")
    sw1 = records(DATA / "lab-sw-01.snmprec")
    srx_records = records(DATA / "srx-01.snmprec")
    neighbors = lldp_neighbors(sw1)
    assert set(neighbors) == {
        "lab-sw-02",
        "lab-ap-01",
        srx.lldp.sys_name,
        "lab-ph-01",
        "lab-cam-01",
        "lab-sw-03",
    }

    # The uplink neighbour carries srx-01's own LLDP identity, read from its capture.
    uplink = neighbors[srx.lldp.sys_name]
    assert uplink["key"].split(".")[1] == "24"  # bridge port 24: ge-0/0/23
    assert uplink["4"] == srx_records["1.0.8802.1.1.2.1.3.1.0"][1]
    assert uplink["5"] == srx_records["1.0.8802.1.1.2.1.3.2.0"][1].lower()
    assert uplink["9"] == srx_records["1.0.8802.1.1.2.1.3.3.0"][1]
    assert uplink["10"] == srx_records["1.0.8802.1.1.2.1.3.4.0"][1]
    if_index = srx_records[f"1.3.6.1.2.1.4.20.1.2.{srx.management_address}"][1]
    assert uplink["6"] == "5"
    assert uplink["7"] == srx_records[f"1.3.6.1.2.1.31.1.1.1.1.{if_index}"][1]

    # Management addresses: every neighbour but lab-cam-01 has one row.
    rows = {o[len(MAN_ADDR) + 1 :] for o in sw1 if o.startswith(f"{MAN_ADDR}.")}
    keyed = {".".join(r.split(".")[:3]): ".".join(r.split(".")[-4:]) for r in rows}
    expected = {
        "lab-sw-02": gen.SW2_ADDRESS,
        "lab-ap-01": gen.EXTERNAL_NEIGHBOR_ADDRESS,
        srx.lldp.sys_name: srx.management_address,
        "lab-ph-01": gen.SILENT_ADDRESS,
        "lab-sw-03": gen.SW3_ADDRESS,
    }
    assert {name: keyed.get(n["key"]) for name, n in neighbors.items()} == {
        **expected,
        "lab-cam-01": None,
    }

    # Capabilities decode to each device's role (supported and enabled alike).
    roles = {
        "lab-sw-02": ["bridge"],
        "lab-ap-01": ["wlanAccessPoint"],
        srx.lldp.sys_name: ["router"],
        "lab-ph-01": ["telephone"],
        "lab-cam-01": ["stationOnly"],
        "lab-sw-03": ["bridge"],
    }
    for name, entry in neighbors.items():
        assert entry["11"] == entry["12"]
        assert decode_capabilities(entry["12"]) == roles[name], name

    # lab-ph-01 has a chassis id of subtype networkAddress: family 1 (IPv4)
    # followed by the silent address (fix-lldp-binary-identifiers D7).
    phone = neighbors["lab-ph-01"]
    assert (phone["4"], phone["5"]) == ("5", "010a630009")
    assert bytes.fromhex(phone["5"])[1:] == bytes(int(o) for o in gen.SILENT_ADDRESS.split("."))
    others = {n: e["4"] for n, e in neighbors.items() if n != "lab-ph-01"}
    assert set(others.values()) == {"4"}  # every other neighbour keeps a MAC chassis id


def test_srx01_data_unchanged(lab_copy: Path) -> None:
    source = lab_copy / "srx-01.snmprec"
    before = source.read_bytes()
    gen.generate(lab_copy)
    assert source.read_bytes() == before  # the generator only reads it
    assert hashlib.sha256((DATA / "srx-01.snmprec").read_bytes()).hexdigest() == SRX01_SHA256
    assert ":numeric|" not in (DATA / "srx-01.snmprec").read_text(encoding="utf-8")


SYS_DESCR, SYS_OBJECT_ID, LLDP_LOC_SYS_DESC = (
    "1.3.6.1.2.1.1.1.0",
    "1.3.6.1.2.1.1.2.0",
    "1.0.8802.1.1.2.1.3.4.0",
)
LLDP_REM_SYS_DESC = "1.0.8802.1.1.2.1.4.1.1.10."
SRX_DESCR = (
    "Juniper Networks, Inc. lab00 internet router, kernel JUNOS 0.0R0.0, "
    "anonymised lab capture (NetScanner lab)"
)


def test_lab_device_identity_is_synthetic() -> None:
    """Devices are identified only by vendor (sanitize-lab-device-identity D1-D3)."""
    srx = records(DATA / "srx-01.snmprec")
    assert srx[SYS_DESCR] == srx[LLDP_LOC_SYS_DESC] == ("4", SRX_DESCR)
    assert srx[SYS_OBJECT_ID] == ("6", "1.3.6.1.4.1.2636.99999.1")

    sw1, sw2, sw3 = (records(DATA / name) for name in OUTPUTS)
    switch = "Juniper Networks, Inc. lab01 Ethernet Switch, synthetic lab device"
    for sw in (sw1, sw3):
        assert sw[SYS_DESCR][1].startswith(switch)
        assert sw[SYS_OBJECT_ID] == ("6", "1.3.6.1.4.1.2636.99999.2")
    assert sw2[SYS_DESCR][1].startswith("lab02 synthetic lab device")
    assert sw2[SYS_OBJECT_ID] == ("6", "1.3.6.1.4.1.12356.99999.1")

    # lab-sw-01 advertises srx-01 with the description read from the capture.
    remote = {v for o, (_, v) in sw1.items() if o.startswith(LLDP_REM_SYS_DESC)}
    assert SRX_DESCR in remote
    assert all(v == SRX_DESCR or v.startswith(switch) or "synthetic" in v for v in remote)


def numeric_entries(path: Path) -> dict[str, dict[str, str]]:
    """OID -> options of every entry that uses snmpsim's numeric variation module."""
    found = {}
    for oid, (tag, value) in records(path).items():
        if tag.endswith(":numeric"):
            found[oid] = dict(option.split("=", 1) for option in value.split(","))
    return found


def test_manifest_records_the_real_device_by_vendor_only() -> None:
    """snmp-lab, scenario "Real device in the lab" (sanitize-lab-device-identity)."""
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    srx = next(d for d in manifest["devices"] if d["label"] == "srx-01")
    assert srx["origin"] == "real-anonymised"
    assert (srx["vendor"], srx["device"]) == ("Juniper", "firewall")
    assert (srx["model"], srx["firmware"]) == ("lab00", "JUNOS 0.0R0.0")
    assert str(srx["capture_date"]) == "2026-11-03"
    note = " ".join(srx["anonymisation"])
    for replaced in ("model and release", "build-date field", "copyright years", "product branch"):
        assert replaced in note
    assert "1.3.6.1.4.1.2636.99999.1" in note


def test_manifest_lists_every_variation_as_synthetic() -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    for device in manifest["devices"]:
        entries = numeric_entries(REPO / "lab" / device["data"])
        listed = {v["oid"]: v for v in device.get("synthetic_variation", [])}
        assert set(entries) == set(listed), device["label"]
        if entries:
            assert device["origin"] == "synthetic"
        for oid, options in entries.items():
            assert listed[oid]["module"] == "numeric"
            assert int(options["rate"]) == listed[oid]["rate"]
            assert ("wrap" in options) == listed[oid]["wrap"]
            unit = "hundredths of a second" if oid == UPTIME else "octets"
            assert listed[oid]["unit"] == unit
    counts = {d["label"]: len(d.get("synthetic_variation", [])) for d in manifest["devices"]}
    assert counts == {"srx-01": 0, "lab-sw-01": 3, "lab-sw-02": 2, "lab-sw-03": 1}


def test_manifest_lists_the_invented_discontinuity_time() -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    objects = {d["label"]: d.get("synthetic_objects", []) for d in manifest["devices"]}
    assert [o["oid"] for o in objects["lab-sw-01"]] == [DISCONTINUITY]
    assert objects["srx-01"] == [] and objects["lab-sw-02"] == []
    sw1 = records(DATA / "lab-sw-01.snmprec")
    if_indexes = {o.rsplit(".", 1)[1] for o in sw1 if o.startswith("1.3.6.1.2.1.2.2.1.1.")}
    times = {o.rsplit(".", 1)[1]: v for o, v in sw1.items() if o.startswith(DISCONTINUITY + ".")}
    assert set(times) == if_indexes and set(times.values()) == {("67", "0")}


def test_variation_keeps_the_constant_value_as_initial(lab_copy: Path) -> None:
    """The counters grow from the value they had as constants: nothing else moved."""
    gen.generate(lab_copy)
    sw1, sw2, _ = (numeric_entries(lab_copy / name) for name in OUTPUTS)
    assert sw1["1.3.6.1.2.1.31.1.1.1.6.524"] == {"rate": "1250000", "initial": "497223098487"}
    assert sw1["1.3.6.1.2.1.31.1.1.1.6.525"] == {"rate": "250000", "initial": "982983819974"}
    assert sw1[UPTIME] == {"rate": "100", "initial": "528273298"}
    assert sw2[UPTIME] == {"rate": "100", "initial": "809441090"}
    assert sw2["1.3.6.1.2.1.2.2.1.10.1"] == {
        "rate": "25000000", "initial": "875788760", "wrap": "1",
    }  # fmt: skip


def test_synthetic_devices_say_so() -> None:
    for name in OUTPUTS:
        descr = records(DATA / name)["1.3.6.1.2.1.1.1.0"][1]
        assert "synthetic lab device" in descr


def local_ports(path: Path) -> dict[str, tuple[str, str]]:
    """LLDP local port number -> (port id subtype, port id)."""
    recs = records(path)
    loc = "1.0.8802.1.1.2.1.3.7.1"
    return {
        o.rsplit(".", 1)[1]: (recs[o][1], recs[f"{loc}.3.{o.rsplit('.', 1)[1]}"][1])
        for o in recs
        if o.startswith(f"{loc}.2.")
    }


def test_lab_sw_03_for_the_topology() -> None:
    """add-topology-view D9: a mutual link, a shared neighbour and a group of phones."""
    sw1, sw3 = records(DATA / "lab-sw-01.snmprec"), records(DATA / "lab-sw-03.snmprec")
    n1, n3 = lldp_neighbors(sw1), lldp_neighbors(sw3)
    assert set(n3) == {"lab-sw-01", "lab-ap-01", "lab-ph-02", "lab-ph-03", "lab-ph-04", "lab-ph-05"}

    # Mutual reports with coherent ports: each side's remote port id and
    # subtype are the other side's local port id and subtype.
    sw1_ports, sw3_ports = (
        local_ports(DATA / "lab-sw-01.snmprec"),
        local_ports(DATA / "lab-sw-03.snmprec"),
    )
    to_sw3, to_sw1 = n1["lab-sw-03"], n3["lab-sw-01"]
    assert (to_sw3["6"], to_sw3["7"]) == sw3_ports[to_sw1["key"].split(".")[1]]
    assert (to_sw1["6"], to_sw1["7"]) == sw1_ports[to_sw3["key"].split(".")[1]]
    assert (to_sw3["7"], to_sw1["7"]) == ("ge-0/0/0", "ge-0/0/22")
    # Each side reports the other's own LLDP chassis id.
    assert to_sw3["5"] == sw3["1.0.8802.1.1.2.1.3.2.0"][1]
    assert to_sw1["5"] == sw1["1.0.8802.1.1.2.1.3.2.0"][1]

    # lab-ap-01 is seen with the same chassis id from both switches.
    assert (n3["lab-ap-01"]["4"], n3["lab-ap-01"]["5"]) == (
        n1["lab-ap-01"]["4"],
        n1["lab-ap-01"]["5"],
    )

    # Four phones: bridge and telephone, no management address.
    man = {
        ".".join(o[len(MAN_ADDR) + 1 :].split(".")[:3]) for o in sw3 if o.startswith(f"{MAN_ADDR}.")
    }
    for name in ("lab-ph-02", "lab-ph-03", "lab-ph-04", "lab-ph-05"):
        assert decode_capabilities(n3[name]["12"]) == ["bridge", "telephone"], name
        assert n3[name]["key"] not in man, name
    assert sw3[f"1.3.6.1.2.1.4.20.1.1.{gen.SW3_ADDRESS}"] == ("64", gen.SW3_ADDRESS)


# --- add-host-location: forwarding cases (design D14) -----------------------


def changed_oids(before: Path, after: Path) -> set[str]:
    old, new = records(before), records(after)
    return {o for o in old.keys() | new.keys() if old.get(o) != new.get(o)}


def test_only_the_location_cases_change(lab_copy: Path, tmp_path: Path) -> None:
    """No new random value: every other line is the previous output."""
    previous = tmp_path / "previous" / "lab" / "snmpsim" / "data"
    previous.mkdir(parents=True)
    shutil.copy(DATA / "srx-01.snmprec", previous)
    gen.generate(previous, location_cases=False)
    gen.generate(lab_copy)
    for name in ("lab-sw-02.snmprec", "lab-sw-03.snmprec"):
        assert (lab_copy / name).read_bytes() == (previous / name).read_bytes(), name

    allowed_rows = {
        f"1.3.6.1.2.1.17.1.4.1.{column}.{port}" for column in (1, 2) for port in (24, 25, 26)
    } | {"1.3.6.1.2.1.17.1.2.0"}  # bridge ports 24 to 26 and dot1dBaseNumPorts
    new_interfaces = (str(gen.SW1_UNIT), str(gen.SW1_AE0))
    changed = changed_oids(previous / "lab-sw-01.snmprec", lab_copy / "lab-sw-01.snmprec")
    unexpected = {
        o
        for o in changed
        if o not in allowed_rows
        and not o.startswith((f"{Q_FDB}.", f"{IF_STACK}."))
        and not (
            o.startswith(("1.3.6.1.2.1.2.2.1.", "1.3.6.1.2.1.31.1.1.1."))
            and o.rsplit(".", 1)[1] in new_interfaces
        )
    }
    assert unexpected == set()

    # Only lab-sw-02's own MAC address leaves the forwarding table; every
    # earlier entry is otherwise unchanged.
    old = records(previous / "lab-sw-01.snmprec")
    new = records(lab_copy / "lab-sw-01.snmprec")
    gone = {o for o in old if o.startswith(f"{Q_FDB}.") and o not in new}
    assert {index_mac(o.split(".")[-6:]) for o in gone} == {"020000aa0200"}
    assert all(new[o] == old[o] for o in old if o.startswith(f"{Q_FDB}.") and o in new)


def test_bridge_port_on_a_logical_unit() -> None:
    sw1 = records(DATA / "lab-sw-01.snmprec")
    assert sw1[f"{BASE_PORT_IF_INDEX}.24"] == ("2", "550")
    assert sw1[f"{IF_NAME}.550"] == ("4", "ge-0/0/23.0")
    assert sw1[f"{IF_TYPE}.550"] == ("2", "53")
    assert sw1[f"{IF_STACK}.550.524"] == ("2", "1")
    assert sw1[f"{IF_NAME}.524"] == ("4", "ge-0/0/23")
    # LLDP still reports srx-01 on the physical port (local port 24, ge-0/0/23).
    srx = gen.read_srx(DATA / "srx-01.snmprec")
    uplink = lldp_neighbors(sw1)[srx.lldp.sys_name]
    assert local_ports(DATA / "lab-sw-01.snmprec")[uplink["key"].split(".")[1]] == (
        "5",
        "ge-0/0/23",
    )


def test_aggregate_with_a_member_towards_lab_sw_02() -> None:
    sw1 = records(DATA / "lab-sw-01.snmprec")
    assert sw1[f"{BASE_PORT_IF_INDEX}.25"] == ("2", "560")
    assert sw1[f"{IF_TYPE}.560"] == ("2", "161")  # ieee8023adLag
    assert sw1[f"{IF_NAME}.560"] == ("4", "ae0")
    members = {o.split(".")[-1] for o in sw1 if o.startswith(f"{IF_STACK}.560.")}
    assert members == {"525", "526"}
    assert {sw1[f"{IF_NAME}.{m}"][1] for m in members} == {"ge-0/0/24", "ge-0/0/25"}
    assert all(sw1[f"{IF_STACK}.560.{m}"] == ("2", "1") for m in members)
    # No bridge port 26: a member is not a bridge port of its own.
    assert f"{BASE_PORT_IF_INDEX}.26" not in sw1
    assert sw1["1.3.6.1.2.1.17.1.2.0"] == ("2", "25")
    ports = {o.rsplit(".", 1)[1] for o in sw1 if o.startswith(f"{BASE_PORT_IF_INDEX}.")}
    assert ports == {str(n) for n in range(1, 26)}
    # lab-sw-02 is the LLDP neighbour of the member ge-0/0/24 ...
    to_sw2 = lldp_neighbors(sw1)["lab-sw-02"]
    assert local_ports(DATA / "lab-sw-01.snmprec")[to_sw2["key"].split(".")[1]] == (
        "5",
        "ge-0/0/24",
    )
    # ... and its only role signal: no learned entry holds a lab-sw-02 MAC
    # address, so managed_mac cannot classify ae0.
    sw2 = records(DATA / "lab-sw-02.snmprec")
    sw2_macs = {v for o, (_, v) in sw2.items() if o.startswith("1.3.6.1.2.1.2.2.1.6.")}
    assert "020000aa0200" in sw2_macs
    assert {mac for mac, _ in sw1_learned(sw1)} & sw2_macs == set()


def test_every_stack_row_is_active_and_known() -> None:
    sw1 = records(DATA / "lab-sw-01.snmprec")
    rows = {o[len(IF_STACK) + 1 :]: v for o, v in sw1.items() if o.startswith(f"{IF_STACK}.")}
    assert set(rows) == {
        "0.550", "550.524", "524.0", "0.560", "560.525", "560.526", "525.0", "526.0",
    }  # fmt: skip
    assert set(rows.values()) == {("2", "1")}
    if_indexes = {o.rsplit(".", 1)[1] for o in sw1 if o.startswith("1.3.6.1.2.1.2.2.1.1.")}
    layers = {layer for row in rows for layer in row.split(".")} - {"0"}
    assert layers <= if_indexes


def test_switches_without_interface_stack_table() -> None:
    for name in ("lab-sw-02.snmprec", "lab-sw-03.snmprec"):
        assert not any(o.startswith(f"{IF_STACK}.") for o in records(DATA / name)), name


def test_forwarding_cases_of_lab_sw_01() -> None:
    srx, sw1_hosts, sw2_hosts, extra = lab_hosts()
    learned = sw1_learned(records(DATA / "lab-sw-01.snmprec"))
    users, servers = gen.SW1_VLANS[10][1], gen.SW1_VLANS[20][1]
    # lab-sw-02's hosts also behind ae0 (bridge port 25).
    assert all(learned[(h.mac, users)] == 25 for h in sw2_hosts)
    # Two hosts only on the uplink (bridge port 24), used nowhere else.
    assert len(extra) == gen.SW1_EXTRA_HOSTS
    used = {h.mac for h in [*sw1_hosts, *sw2_hosts]} | {srx.mac}
    assert all(h.mac not in used for h in extra)
    assert {p for (mac, _), p in learned.items() if mac in {h.mac for h in extra}} == {24}
    # The first host on two access ports, one per VLAN.
    first = sw1_hosts[0].mac
    assert {k: v for k, v in learned.items() if k[0] == first} == {
        (first, servers): 1,  # ge-0/0/0
        (first, users): 22,  # ge-0/0/21
    }
    # No bridge port 26 in any entry.
    assert 26 not in learned.values()


def test_every_learned_host_has_an_srx_01_arp_entry() -> None:
    srx, *_ = lab_hosts()
    srx_macs = {h.mac for hosts in srx.hosts_by_interface.values() for h in hosts}
    learned = {mac for mac, _ in sw1_learned(records(DATA / "lab-sw-01.snmprec"))}
    assert learned - {srx.mac} <= srx_macs
    sw2 = records(DATA / "lab-sw-02.snmprec")
    sw2_learned = {
        index_mac(o.split(".")[-6:])
        for o, (_, v) in sw2.items()
        if o.startswith(f"{D_FDB}.3.") and v == "3"
    }
    assert sw2_learned - {"020000aa0100"} <= srx_macs  # lab-sw-01's MAC address on port1


def test_entries_to_discard() -> None:
    sw1 = records(DATA / "lab-sw-01.snmprec")
    statuses = {v for o, (_, v) in sw1.items() if o.startswith(f"{Q_FDB}.3.")}
    assert {"4", "5"} <= statuses  # self and mgmt
    sw2 = records(DATA / "lab-sw-02.snmprec")
    assert "4" in {v for o, (_, v) in sw2.items() if o.startswith(f"{D_FDB}.3.")}
    assert not any(o.startswith(f"{Q_FDB}.") for o in sw2)  # BRIDGE-MIB only


def test_manifest_lists_the_location_cases() -> None:
    manifest = yaml.safe_load(MANIFEST.read_text(encoding="utf-8"))
    sw1 = next(d for d in manifest["devices"] if d["label"] == "lab-sw-01")
    cases = {c["case"]: c for c in sw1["location_cases"]}
    assert set(cases) == {
        "hosts behind an aggregate",
        "hosts only on the uplink",
        "host on two access ports",
        "logical unit",
        "link aggregate",
    }
    assert {c["origin"] for c in cases.values()} == {"synthetic"}
    derived = {v["values"] for v in sw1["derived_values"]}
    assert any("only on the uplink" in v for v in derived)
    assert any("behind ae0" in v for v in derived)

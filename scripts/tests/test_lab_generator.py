# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Tests for lab/generate_synthetic.py: reproducible, consistent and confidential."""

from __future__ import annotations

import hashlib
import io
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
OUTPUTS = ("lab-sw-01.snmprec", "lab-sw-02.snmprec")
MANIFEST = REPO / "lab" / "manifest.yaml"
UPTIME = "1.3.6.1.2.1.1.3.0"
DISCONTINUITY = "1.3.6.1.2.1.31.1.1.1.19"
# SHA-256 of the anonymised srx-01 capture as reviewed; it is never regenerated.
SRX01_SHA256 = "8032f9ab82c4a8db12b88ea81c8315c7a5203ef20b76483fcd13f398b385ad03"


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
    sw1, sw2 = (records(DATA / name) for name in OUTPUTS)

    # FDB of lab-sw-01: learned entries are srx-01's hosts, srx-01 itself
    # (uplink) or lab-sw-02; the rest are the switch's own self/mgmt entries.
    learned_macs = set()
    for oid, (_, status) in sw1.items():
        if oid.startswith("1.3.6.1.2.1.17.7.1.2.2.1.3.") and status == "3":
            octets = oid.split(".")[-6:]
            learned_macs.add("".join(f"{int(o):02x}" for o in octets))
    assert srx.mac in learned_macs and "020000aa0200" in learned_macs
    hosts = learned_macs - {srx.mac, "020000aa0200"}
    assert len(hosts) == gen.SW1_HOSTS and hosts <= srx_macs

    # LLDP neighbours: lab-sw-02 advertises lab-sw-02's own address, srx-01 its
    # management address, lab-ph-01 the silent address, lab-ap-01 an external one.
    man = [o for o in sw1 if o.startswith("1.0.8802.1.1.2.1.4.2.1.3.")]
    advertised = {".".join(o.split(".")[-4:]) for o in man}
    assert advertised == {
        gen.SW2_ADDRESS,
        gen.EXTERNAL_NEIGHBOR_ADDRESS,
        srx.management_address,
        gen.SILENT_ADDRESS,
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


def numeric_entries(path: Path) -> dict[str, dict[str, str]]:
    """OID -> options of every entry that uses snmpsim's numeric variation module."""
    found = {}
    for oid, (tag, value) in records(path).items():
        if tag.endswith(":numeric"):
            found[oid] = dict(option.split("=", 1) for option in value.split(","))
    return found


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
    assert counts == {"srx-01": 0, "lab-sw-01": 3, "lab-sw-02": 2}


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
    sw1, sw2 = (numeric_entries(lab_copy / name) for name in OUTPUTS)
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

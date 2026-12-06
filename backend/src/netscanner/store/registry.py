# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Registries of names that are stored as text and validated in code (design D8, D12).

MIB objects, methods, query outcomes, indicators, error categories and vendor
enterprise numbers live here, so adding one needs no migration. Unknown names
are rejected before anything is written.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from netscanner.store.errors import UnknownNameError

# --- MIB objects ------------------------------------------------------------

MIB_OBJECTS: frozenset[str] = frozenset(
    {
        "SNMPv2-MIB::system",
        "ENTITY-MIB::entPhysicalTable",
        "LLDP-MIB::lldpLocalSystemData",
        "LLDP-MIB::lldpLocPortTable",
        "LLDP-MIB::lldpRemTable",
        "LLDP-MIB::lldpRemManAddrTable",
        "CISCO-CDP-MIB::cdpCacheTable",
        "IF-MIB::ifTable",
        "IF-MIB::ifXTable",
        "IF-MIB::ifStackTable",
        "IP-MIB::ipAddressTable",
        "IP-MIB::ipAddrTable",
        "IP-MIB::ipNetToPhysicalTable",
        "IP-MIB::ipNetToMediaTable",
        "BRIDGE-MIB::dot1dBase",
        "BRIDGE-MIB::dot1dBasePortTable",
        "BRIDGE-MIB::dot1dTpFdbTable",
        "Q-BRIDGE-MIB::dot1qTpFdbTable",
        "Q-BRIDGE-MIB::dot1qVlanCurrentTable",
    }
)

# Query sets the project defines for interface polling (add-interface-polling
# D4): GET requests of selected objects, not MIB tables. They name polling
# queries only and are never an inventory source, so a counter GET never counts
# as the latest query of an inventory table.
POLLING_QUERIES: frozenset[str] = frozenset(
    {"NETSCANNER::ifCounters64", "NETSCANNER::ifCounters32"}
)

ADDRESS_TABLES = frozenset({"IP-MIB::ipAddressTable", "IP-MIB::ipAddrTable"})
IP_MAC_TABLES = frozenset({"IP-MIB::ipNetToPhysicalTable", "IP-MIB::ipNetToMediaTable"})
NEIGHBOR_TABLES = {"LLDP-MIB::lldpRemTable": "lldp", "CISCO-CDP-MIB::cdpCacheTable": "cdp"}
# Forwarding tables (add-host-location D3): Q-BRIDGE-MIB first, BRIDGE-MIB as the fallback.
FDB_TABLES = frozenset({"Q-BRIDGE-MIB::dot1qTpFdbTable", "BRIDGE-MIB::dot1dTpFdbTable"})


def check_mib_object(name: str) -> str:
    """A MIB table or a polling query set; anything else is refused."""
    if name not in MIB_OBJECTS and name not in POLLING_QUERIES:
        raise UnknownNameError(f"unknown MIB object: {name!r}")
    return name


# --- Methods ----------------------------------------------------------------


class Origin(StrEnum):
    OBSERVED = "observed"
    INFERRED = "inferred"


@dataclass(frozen=True)
class Method:
    """A registered derivation (observed) or inference (inferred) method."""

    name: str
    origin: Origin
    version: int
    description: str
    assumptions: str


_METHODS = (
    Method(
        "ifhighspeed-when-ifspeed-saturated",
        Origin.OBSERVED,
        1,
        "Speed in bit/s from ifHighSpeed (Mbit/s) when ifSpeed is at its maximum.",
        "None beyond IF-MIB: ifSpeed reports 4294967295 when the speed does not fit.",
    ),
    Method(
        "ipaddress-ifindex",
        Origin.OBSERVED,
        1,
        "Address linked to the interface whose ifIndex the address table names.",
        "None beyond IP-MIB: ipAddressIfIndex and ipAdEntIfIndex are ifIndex values.",
    ),
    Method(
        "ip-mac-ifindex",
        Origin.OBSERVED,
        1,
        "IP-MAC entry linked to the interface whose ifIndex the entry names.",
        "None beyond IP-MIB: ipNetToPhysicalIfIndex and ipNetToMediaIfIndex are ifIndex values.",
    ),
    Method(
        "cdp-cache-ifindex",
        Origin.OBSERVED,
        1,
        "CDP neighbour entry linked to the interface whose ifIndex is its cdpCacheIfIndex.",
        "None beyond CISCO-CDP-MIB: cdpCacheIfIndex is the ifIndex of the local interface.",
    ),
    Method(
        "lldp-portid-ifname",
        Origin.OBSERVED,
        1,
        "LLDP local port mapped to the interface whose ifName equals the port id.",
        "None beyond 802.1AB: port id subtype interfaceName(5) carries ifName.",
    ),
    Method(
        "lldp-portnum-equals-ifindex",
        Origin.INFERRED,
        1,
        "LLDP local port mapped to the interface whose ifIndex equals lldpLocPortNum.",
        "Assumes lldpLocPortNum equals ifIndex, which 802.1AB does not guarantee (H1).",
    ),
    Method(
        "lldp-port-description-match",
        Origin.INFERRED,
        1,
        "LLDP local port mapped to the only interface whose ifDescr equals lldpLocPortDesc.",
        "Assumes descriptions are unique and copied verbatim; a heuristic.",
    ),
    Method(
        "enterprise-registry",
        Origin.INFERRED,
        1,
        "Vendor name looked up from the enterprise number of sysObjectID.",
        "Assumes the enterprise that owns the agent's OID made the hardware; false for "
        "OEM devices and generic agents, which the registry marks.",
    ),
    Method(
        "sysdescr-model-pattern",
        Origin.INFERRED,
        1,
        "Model and software version taken from 'model <x>' and 'version <y>' fragments "
        "of sysDescr.",
        "Assumes sysDescr labels them with these words; free text with no standard format.",
    ),
    Method(
        "juniper-sysdescr-pattern",
        Origin.INFERRED,
        1,
        "Juniper model and JUNOS version from the sysDescr format of the srx-01 capture "
        "('<model> internet router, kernel JUNOS <version>'), for sysObjectID in enterprise "
        "2636 when ENTITY-MIB and the generic pattern give nothing.",
        "Assumes other Juniper devices describe themselves like the one captured device; "
        "any other format infers nothing.",
    ),
    Method(
        "chassis-id",
        Origin.INFERRED,
        1,
        "Observations attached to the device that reported the same LLDP chassis id.",
        "Assumes chassis ids are unique and stable, which no standard guarantees (H3).",
    ),
    Method(
        "address",
        Origin.INFERRED,
        1,
        "Observations attached to the device already known at the queried address.",
        "Assumes the address still belongs to the same device; addresses are not identities.",
    ),
)

# Rates of interface polling (add-interface-polling D8): observed when the data
# determine the number of counter wraps, inferred when it has to be assumed.
_RATE_METHODS = (
    Method(
        "counter-delta",
        Origin.OBSERVED,
        1,
        "Rate from the difference of two counter samples of one selection, when the "
        "counter did not wrap: a 64-bit counter, or a 32-bit counter whose increment is "
        "the only one within the interface's speed bound.",
        "None beyond IF-MIB: counters are meaningful through their differences; pairs "
        "across an agent restart or a counter discontinuity are not used.",
    ),
    Method(
        "counter32-single-wrap",
        Origin.OBSERVED,
        1,
        "Rate from a 32-bit counter that decreased between two samples: the difference "
        "plus 2^32, the only increment within the interface's speed bound.",
        "IF-MIB wrap at 2^32, and the speed as a limit, valid only for ethernetCsmacd "
        "and ieee8023adLag interfaces with a known speed (hypothesis HP7).",
    ),
    Method(
        "counter32-minimum-increment",
        Origin.INFERRED,
        1,
        "Smallest increment compatible with two 32-bit counter values, (B - A) mod 2^32, "
        "when the number of wraps is not determined by the data.",
        "Assumes no further wrap happened between the two samples; for octets this may be "
        "false, so the value is flagged unreliable unless the speed rules it out.",
    ),
)

# Neighbour view (add-device-neighbors D3, D6): computed when reading, never
# stored. A match is always inferred; a capability decoding follows the MIB.
_NEIGHBOR_METHODS = (
    Method(
        "neighbor-chassis-id",
        Origin.INFERRED,
        1,
        "LLDP neighbour entry matched to the device whose stored chassis id subtype and "
        "value equal the entry's remote chassis id subtype and value.",
        "Assumes chassis ids are unique and that a device advertises its own "
        "lldpLocChassisId to its neighbours; neither is guaranteed (H3, N1).",
    ),
    Method(
        "neighbor-management-address",
        Origin.INFERRED,
        1,
        "Neighbour entry matched to the device that has one of the entry's advertised "
        "management addresses among its stored addresses.",
        "Assumes the address still belongs to the same device and that the advertised "
        "address is one of the device's own (N2); addresses are not identities.",
    ),
    Method(
        "neighbor-chassis-address",
        Origin.INFERRED,
        1,
        "LLDP neighbour entry matched to the device that has, among its stored addresses, "
        "the address decoded from the entry's networkAddress chassis id "
        "(fix-lldp-binary-identifiers D5).",
        "Assumes the address that identifies the neighbour's chassis belongs to that "
        "device; a chassis id is an identifier, not an address to manage it (N3).",
    ),
    Method(
        "topology-same-chassis",
        Origin.INFERRED,
        1,
        "Neighbour entries of several devices shown as one unmanaged node because they "
        "report the same LLDP chassis id subtype and value, or the same CDP device id "
        "(add-topology-view D2).",
        "Assumes a chassis or device id identifies one device (H3); never applied across "
        "LLDP and CDP, nor to entries without an identifier.",
    ),
    Method(
        "topology-mutual-adjacency",
        Origin.INFERRED,
        1,
        "Two managed devices that report each other, each reporting as remote port the "
        "other's own local port id (LLDP) or interface name (CDP), shown as one confirmed "
        "link (add-topology-view D3).",
        "Assumes two coherent reports describe the same cable; the identity of each end is "
        "the neighbour view's inferred match (T1 for the port formats).",
    ),
    Method(
        "lldp-capabilities-bits",
        Origin.OBSERVED,
        1,
        "LLDP system capabilities decoded from LldpSystemCapabilitiesMap, bit 0 being the "
        "most significant bit of the first octet.",
        "None beyond LLDP-MIB: the BITS definition names each position.",
    ),
    Method(
        "cdp-capabilities-bits",
        Origin.OBSERVED,
        1,
        "CDP capabilities decoded from cdpCacheCapabilities as a 32-bit value, the least "
        "significant bit being router.",
        "None beyond CISCO-CDP-MIB and the CDP capability bits it refers to.",
    ),
)

# sFlow traffic analysis (add-sflow-analysis D5, D9): estimates from samples,
# and the deviation rule computed when reading.
_SFLOW_METHODS = (
    Method(
        "sflow-sample-scaling",
        Origin.INFERRED,
        1,
        "Bytes and frames a set of sFlow flow samples stands for: the sum of each sample's "
        "frame length times its own sampling rate, and of the sampling rates.",
        "Random 1-in-N sampling as described by sFlow.org; the agent reports the right rate "
        "and frame length. Relative error at 95 % is 1.96 * sqrt(V) / bytes, with "
        "V = sum of N(N-1)L^2 over the samples.",
    ),
    Method(
        "sflow-mean-deviation",
        Origin.INFERRED,
        1,
        "A key whose estimated bytes in an interval exceed the factor times its mean over "
        "the previous intervals in which it appeared, with minimum samples and baseline.",
        "The factor, baseline and minimum samples are hypotheses (S1, S2); daily cycles "
        "are not modelled; a key without a baseline raises nothing.",
    ),
)

# NetFlow v5 and the attribution of pushed flow data (add-netflow-v5-input D5-D8, D11).
_NETFLOW_METHODS = (
    Method(
        "netflow-sample-scaling",
        Origin.INFERRED,
        1,
        "Bytes and frames that NetFlow v5 records of a sampled exporter stand for: each "
        "record's octets and packets times the sampling interval of its own datagram header.",
        "The header's interval is the one the exporter applied (hypothesis NF1); random 1-in-N "
        "sampling. V adds N(N-1) octets^2 / packets per record, every packet at the flow's mean "
        "length, so V is underestimated when sizes vary within a flow; under deterministic "
        "1-in-N sampling the random model is itself an approximation.",
    ),
    Method(
        "netflow-exporter-count",
        Origin.OBSERVED,
        1,
        "Octets and packets the exporter counted itself, for NetFlow v5 flows lying wholly "
        "inside one interval, under a header that declares no sampling: a plain sum.",
        "Holds only if the header's declaration of no sampling is true (hypothesis NF1). NetFlow "
        "v5 counts Layer 3 bytes (IP header and payload), not frames.",
    ),
    Method(
        "netflow-uniform-apportioning",
        Origin.INFERRED,
        1,
        "The part of a NetFlow v5 flow that crosses interval boundaries that falls in each "
        "interval: its octets and packets times the share of its span inside the interval, the "
        "parts adding up exactly to the flow.",
        "A constant rate within the flow; flow times from sys_uptime are right (NF4); later "
        "parts of an interval may still arrive while it is provisional.",
    ),
    Method(
        "netflow-mean-deviation",
        Origin.INFERRED,
        1,
        "A key whose NetFlow bytes in a final interval exceed the factor times its mean over "
        "the previous intervals in which it appeared, on the NetFlow series only.",
        "The factor and baseline are hypotheses (S1, S2); the minimum samples apply to sampled "
        "values only; provisional intervals are never evaluated.",
    ),
    Method(
        "netflow-port-assignment",
        Origin.INFERRED,
        1,
        "The device of a NetFlow v5 datagram: the inventory device holding the address that "
        "NETSCANNER_NETFLOW_EXPORTERS assigns to the port the datagram arrived on.",
        "Only that device sends to that port; nothing in a NetFlow v5 datagram names its "
        "exporter, and NetFlow has no authentication.",
    ),
    Method(
        "netflow-source-address",
        Origin.INFERRED,
        1,
        "The device of a NetFlow v5 datagram on a port without assignment: the one in-scope "
        "inventory device holding its UDP source address, never a gateway of the container.",
        "The source address was not rewritten on its way (it is behind Docker Desktop); "
        "NetFlow has no authentication.",
    ),
    Method(
        "sflow-agent-address",
        Origin.OBSERVED,
        1,
        "The device of an sFlow v5 datagram: the inventory device holding the agent address "
        "the datagram carries, a field sFlow defines.",
        "None beyond sFlow v5 and the inventory; sFlow has no authentication, so it keeps out "
        "what is not ours, never an attacker.",
    ),
)

# Host location (add-host-location D3, D6, D7, D16): the translations of a
# forwarding entry are MIB cross-references, stored as observed; port roles and
# locations are computed when reading, always inferred.
_HOST_METHODS = (
    Method(
        "fdb-bridge-port-ifindex",
        Origin.OBSERVED,
        1,
        "Forwarding entry linked to the interface whose ifIndex dot1dBasePortIfIndex gives "
        "for the entry's bridge port.",
        "None beyond BRIDGE-MIB: dot1dBasePortIfIndex is the ifIndex of the bridge port.",
    ),
    Method(
        "fdb-id-vlan",
        Origin.OBSERVED,
        1,
        "VLAN of a Q-BRIDGE forwarding entry: the only VLAN whose dot1qVlanFdbId equals the "
        "entry's filtering database.",
        "None beyond Q-BRIDGE-MIB; a filtering database shared by several VLANs gives no "
        "VLAN (fdb_id_shared).",
    ),
    Method(
        "fdb-ifstack-lower-layer",
        Origin.OBSERVED,
        1,
        "Physical port of a forwarding entry: the interface reached by following the active "
        "lower layers of ifStackTable from the bridge-port interface; an interface of "
        "ifType ieee8023adLag with several lower layers is the port.",
        "None beyond IF-MIB: only active rows count, and a branch on any other ifType is "
        "not followed (stack_branch_ambiguous).",
    ),
    Method(
        "host-port-role",
        Origin.INFERRED,
        1,
        "Role of a port where hosts are seen: infrastructure when a present LLDP or CDP "
        "neighbour on it is managed or advertises a network capability, a managed device "
        "reports it as its neighbour's port, or it holds a managed device's MAC address; for "
        "a link aggregate, also the signals of its members; access otherwise, unknown "
        "without an interface or without established members. Computed when reading.",
        "Network devices behind a port show through these signals; an unmanaged switch "
        "without them looks like access (a known limitation). Which interface reports LLDP "
        "on an aggregate is hypothesis HL8.",
    ),
    Method(
        "host-location-access-port",
        Origin.INFERRED,
        1,
        "Host located directly on the only access port among its confirmed sightings, with "
        "no unknown port and no unconfirmed alternative. Computed when reading.",
        "A MAC address learned on an access port is directly behind it; an unmanaged switch "
        "or hub behind the port is not seen.",
    ),
    Method(
        "host-location-candidates",
        Origin.INFERRED,
        1,
        "Probable location of a host: every candidate port of its confirmed sightings, with "
        "one reason (several access ports, only infrastructure ports, an unknown port or an "
        "unconfirmed alternative). Computed when reading.",
        "The host is behind one of the candidates; with only infrastructure ports it is "
        "somewhere beyond them.",
    ),
)

METHODS: dict[str, Method] = {
    m.name: m
    for m in (
        *_METHODS,
        *_RATE_METHODS,
        *_NEIGHBOR_METHODS,
        *_SFLOW_METHODS,
        *_NETFLOW_METHODS,
        *_HOST_METHODS,
    )
}
MATCH_METHODS = ("neighbor-chassis-id", "neighbor-management-address")
IDENTITY_METHODS = frozenset({"chassis-id", "address"})


def get_method(name: str) -> Method:
    try:
        return METHODS[name]
    except KeyError:
        raise UnknownNameError(f"unknown method: {name!r}") from None


# --- Query outcomes ---------------------------------------------------------


class Outcome(StrEnum):
    OK = "ok"
    EMPTY = "empty"
    NOT_AVAILABLE = "not_available"
    NO_RESPONSE = "no_response"
    PARTIAL = "partial"
    ERROR = "error"


COMPLETE_OUTCOMES = frozenset({Outcome.OK, Outcome.EMPTY})
INDICATOR_OUTCOMES = frozenset({Outcome.EMPTY, Outcome.NOT_AVAILABLE})


class Indicator(StrEnum):
    """What the device returned that an empty or not available outcome is based on."""

    NO_SUCH_OBJECT = "noSuchObject"
    NO_SUCH_INSTANCE = "noSuchInstance"
    END_OF_MIB_VIEW = "endOfMibView"
    END_OF_SUBTREE = "end_of_subtree"
    # The column probe returned a value: an ambiguous answer kept for review.
    VALUE_RETURNED = "value_returned"


class Operation(StrEnum):
    GET = "get"
    GETNEXT = "getnext"
    GETBULK = "getbulk"
    WALK = "walk"


class SnmpVersion(StrEnum):
    V1 = "1"
    V2C = "2c"
    V3 = "3"


# SNMP error statuses (RFC 3416) and USM report counters (RFC 3414) that the
# client names in its categories (design D6 of add-snmp-client-and-lab).
SNMP_ERROR_STATUSES = (
    "tooBig",
    "noSuchName",
    "badValue",
    "readOnly",
    "genErr",
    "noAccess",
    "wrongType",
    "wrongLength",
    "wrongEncoding",
    "wrongValue",
    "noCreation",
    "inconsistentValue",
    "resourceUnavailable",
    "commitFailed",
    "undoFailed",
    "authorizationError",
    "notWritable",
    "inconsistentName",
)
SNMP_V3_REPORTS = (
    "unknownUserName",
    "wrongDigest",
    "unsupportedSecLevel",
    "notInTimeWindow",
    "unknownEngineID",
    "decryptionError",
)

ERROR_CATEGORIES: frozenset[str] = frozenset(
    {
        # One vocabulary in the style of design D6 (add-snmp-client-and-lab).
        "timeout",
        "decode_error",
        "transport_error",
        "non_increasing_oid",
        "row_limit",
        # Datagram budget of a run (design D6 of add-discovery-and-basic-inventory).
        "request_limit",
        # Reasons a discovery run fails (design D7 of add-discovery-and-basic-inventory).
        "empty_scope",
        "scope_not_allowed",
        "limits_not_allowed",
        "credential_unreadable",
        "validation_error",
        "database_error",
        "internal_error",
        *(f"error_status:{name}" for name in SNMP_ERROR_STATUSES),
        *(f"v3_report:{name}" for name in SNMP_V3_REPORTS),
    }
)


def check_error_category(name: str) -> str:
    if name not in ERROR_CATEGORIES:
        # Not echoed: a wrong category may be raw exception text.
        raise UnknownNameError("unknown error category")
    return name


# --- Vendors ----------------------------------------------------------------

VENDORS: dict[int, str] = {
    9: "Cisco",
    11: "HPE",
    2636: "Juniper",
    12356: "Fortinet",
    14823: "Aruba",
    14988: "MikroTik",
    41112: "Ubiquiti",
}
# Enterprise numbers of generic SNMP agents: they do not identify the hardware vendor.
GENERIC_AGENTS: dict[int, str] = {8072: "Net-SNMP"}


class VendorStatus(StrEnum):
    KNOWN = "known"
    GENERIC_AGENT = "generic_agent"
    NOT_IN_REGISTRY = "not_in_registry"


def lookup_vendor(enterprise_number: int) -> tuple[VendorStatus, str | None]:
    if enterprise_number in GENERIC_AGENTS:
        return VendorStatus.GENERIC_AGENT, None
    if enterprise_number in VENDORS:
        return VendorStatus.KNOWN, VENDORS[enterprise_number]
    return VendorStatus.NOT_IN_REGISTRY, None


ENTERPRISES_PREFIX = "1.3.6.1.4.1."


def enterprise_number(sys_object_id: str) -> int | None:
    """Enterprise number in a ``sysObjectID`` (decoding, hence observed)."""
    if not sys_object_id.startswith(ENTERPRISES_PREFIX):
        return None
    head = sys_object_id[len(ENTERPRISES_PREFIX) :].split(".", 1)[0]
    return int(head) if head.isdigit() else None

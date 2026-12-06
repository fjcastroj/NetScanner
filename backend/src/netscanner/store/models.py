# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Tables of the provenance model (design D7, D8) and their ORM classes.

Tables are declared with SQLAlchemy Core so that observation tables can take
their provenance groups from :func:`provenance_group`; the ORM classes map
them for reads. Writes of observations go through ``netscanner.store.observations``.
"""

from __future__ import annotations

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Double,
    ForeignKey,
    ForeignKeyConstraint,
    Identity,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    Numeric,
    SmallInteger,
    String,
    Table,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, CIDR, INET, JSONB, MACADDR
from sqlalchemy.orm import DeclarativeBase

from netscanner.store.groups import GroupSpec, provenance_group

NAME = 255
DESCRIPTION = 1024
CATEGORY = 64
IF_INDEX_MAX = 2147483647

metadata = MetaData(
    naming_convention={
        "pk": "pk_%(table_name)s",
        "uq": "uq_%(table_name)s_%(column_0_N_name)s",
        "ix": "ix_%(table_name)s_%(column_0_N_name)s",
        "ck": "ck_%(table_name)s_%(constraint_name)s",
        "fk": "fk_%(table_name)s_%(column_0_N_name)s",
    }
)


def _id() -> Column:
    return Column("id", BigInteger, Identity(), primary_key=True)


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _ts(name: str, nullable: bool = True) -> Column:
    return Column(name, DateTime(timezone=True), nullable=nullable)


RUN_KINDS = ("discovery", "rediscovery", "polling")
RUN_STATUSES = ("pending", "running", "completed", "failed", "interrupted")
OUTCOMES = ("ok", "empty", "not_available", "no_response", "partial", "error")
INDICATORS = (
    "noSuchObject",
    "noSuchInstance",
    "endOfMibView",
    "end_of_subtree",
    "value_returned",
)
OPERATIONS = ("get", "getnext", "getbulk", "walk")
SNMP_VERSIONS = ("1", "2c", "3")
REACHED_VIA = ("seed", "lldp", "cdp", "ip-mac")
# Why a candidate of a run was not queried or led to no device (device-discovery spec).
SKIP_REASONS = (
    "out_of_scope",
    "excluded",
    "special_address",
    "already_known",
    "max_depth",
    "limit_reached",
    "no_response",
    "auth_failed",
    "query_error",
)
CREDENTIAL_VERSIONS = ("v2c", "v3")
ADDRESS_SOURCES = ("address_table", "management")
IP_MAC_TYPES = ("other", "dynamic", "static", "local")
RESOLUTION_STATUSES = ("active", "conflicted")
VENDOR_STATUSES = ("known", "generic_agent", "not_in_registry")
# Why a translation of a forwarding entry could not be made (add-host-location D3, D16).
PORT_FAILURES = ("bridge_port_zero", "bridge_port_not_mapped", "interface_unknown")
VLAN_FAILURES = ("bridge_mib", "fdb_id_not_mapped", "fdb_id_shared", "vlan_table_unavailable")
STACK_FAILURES = (
    "stack_branch_ambiguous",
    "stack_table_unavailable",
    "stack_incomplete",
    "lower_layer_unknown",
    "stack_loop",
)
# Forwarding-table attempt of a device in a run (add-host-location D17).
FDB_ATTEMPT_STATUSES = (
    "complete",
    "partial",
    "no_response",
    "skipped",
    "error",
    "not_available",
    "not_bridge",
)


# --- Groups (design D4) -----------------------------------------------------

DEVICE_GROUPS = (
    GroupSpec(
        "devices",
        "system",
        ("sys_name", "sys_descr", "sys_object_id", "sys_uptime", "enterprise_number"),
    ),
    GroupSpec("devices", "chassis", ("chassis_id_subtype", "chassis_id")),
    GroupSpec("devices", "vendor", ("vendor_name", "vendor_status")),
    GroupSpec("devices", "model", ("model", "software_version")),
)
INTERFACE_GROUPS = (
    GroupSpec(
        "interfaces",
        "base",
        (
            "if_descr",
            "if_type",
            "if_speed",
            "phys_address",
            "admin_status",
            "oper_status",
            "last_change",
        ),
    ),
    GroupSpec("interfaces", "ext", ("if_name", "if_alias", "if_high_speed")),
    GroupSpec("interfaces", "speed", ("speed_bps",)),
)
NEIGHBOR_GROUPS = (
    GroupSpec(
        "neighbor_entries",
        "entry",
        (
            "remote_chassis_id_subtype",
            "remote_chassis_id",
            "remote_port_id_subtype",
            "remote_port_id",
            "remote_sys_name",
            "remote_port_desc",
            "remote_sys_desc",
            "remote_capabilities",
        ),
    ),
    GroupSpec("neighbor_entries", "man_addr", ("man_addresses",)),
    GroupSpec(
        "neighbor_entries",
        "local_map",
        ("local_port_id_subtype", "local_port_id", "local_interface_id", "local_map_failure"),
    ),
)
ADDRESS_GROUP = GroupSpec(
    "device_addresses",
    "address",
    ("if_index", "interface_id"),
    prefixed=False,
    required=True,
)
IP_MAC_GROUP = GroupSpec(
    "ip_mac_entries",
    "entry",
    ("mac_address", "entry_type", "interface_id"),
    prefixed=False,
    required=True,
)
# Forwarding entries (add-host-location D3): the row itself, observed from the
# forwarding table, and three observed translations, each with its own sources.
FDB_GROUPS = (
    GroupSpec("fdb_entries", "entry", (), required=True),
    GroupSpec("fdb_entries", "port_map", ("if_index", "interface_id", "port_failure")),
    GroupSpec("fdb_entries", "vlan_map", ("vlan_id", "vlan_failure")),
    GroupSpec("fdb_entries", "stack_map", ("port_if_index", "port_interface_id", "stack_failure")),
)
# Aggregate members from ifStackTable (add-host-location D16), observed.
AGGREGATE_MEMBER_GROUP = GroupSpec(
    "aggregate_members",
    "member",
    ("member_interface_id",),
    prefixed=False,
    required=True,
)
RESOLUTION_GROUP = GroupSpec(
    "identity_resolutions", "resolution", ("status",), prefixed=False, required=True
)

GROUPS: dict[str, tuple[GroupSpec, ...]] = {
    "devices": DEVICE_GROUPS,
    "interfaces": INTERFACE_GROUPS,
    "neighbor_entries": NEIGHBOR_GROUPS,
    "device_addresses": (ADDRESS_GROUP,),
    "ip_mac_entries": (IP_MAC_GROUP,),
    "fdb_entries": FDB_GROUPS,
    "aggregate_members": (AGGREGATE_MEMBER_GROUP,),
    "identity_resolutions": (RESOLUTION_GROUP,),
}


def _groups(*specs: GroupSpec, device_column: str = "device_id") -> list:
    return [item for spec in specs for item in provenance_group(spec, device_column)]


# --- Runs and queries -------------------------------------------------------

collection_runs = Table(
    "collection_runs",
    metadata,
    _id(),
    Column("kind", String(16), nullable=False),
    Column("status", String(16), nullable=False),
    _ts("requested_at", nullable=False),
    _ts("started_at"),
    _ts("finished_at"),
    Column("parameters", JSONB, nullable=False),
    Column("summary", JSONB(none_as_null=True)),
    Column("error_category", String(CATEGORY)),
    CheckConstraint(_in("kind", RUN_KINDS), name="kind"),
    CheckConstraint(_in("status", RUN_STATUSES), name="status"),
    CheckConstraint(
        "(status = 'pending' AND started_at IS NULL AND finished_at IS NULL)"
        " OR (status = 'running' AND started_at IS NOT NULL AND finished_at IS NULL)"
        " OR (status IN ('completed', 'failed') AND started_at IS NOT NULL"
        " AND finished_at IS NOT NULL)"
        " OR (status = 'interrupted' AND finished_at IS NOT NULL)",
        name="lifecycle",
    ),
    CheckConstraint("started_at >= requested_at", name="started_order"),
    CheckConstraint("finished_at >= coalesce(started_at, requested_at)", name="finished_order"),
)
# At most one active discovery run (design D7): a second insert fails atomically.
Index(
    "uq_collection_runs_one_active_discovery",
    text("(true)"),
    unique=True,
    postgresql_where=text(
        "status IN ('pending', 'running') AND kind IN ('discovery', 'rediscovery')"
    ),
)

snmp_queries = Table(
    "snmp_queries",
    metadata,
    _id(),
    Column("run_id", BigInteger, ForeignKey("collection_runs.id"), nullable=False, index=True),
    Column("target_address", INET, nullable=False),
    Column("device_id", BigInteger, ForeignKey("devices.id")),
    Column("mib_object", String(NAME), nullable=False),
    Column("operation", String(16), nullable=False),
    Column("snmp_version", String(4), nullable=False),
    Column("outcome", String(16), nullable=False),
    Column("indicator", String(32)),
    Column("error_category", String(CATEGORY)),
    Column("row_count", Integer, nullable=False),
    Column("rejected_count", Integer, nullable=False, server_default=text("0")),
    Column("request_count", Integer, nullable=False),
    _ts("started_at", nullable=False),
    Column("duration_ms", Integer, nullable=False),
    UniqueConstraint("id", "device_id"),
    # Samples reference (query, run) so a sample cannot belong to another run
    # than its query's (add-interface-polling D5).
    UniqueConstraint("id", "run_id"),
    CheckConstraint(_in("operation", OPERATIONS), name="operation"),
    CheckConstraint(_in("snmp_version", SNMP_VERSIONS), name="snmp_version"),
    CheckConstraint(_in("outcome", OUTCOMES), name="outcome"),
    CheckConstraint(_in("indicator", INDICATORS), name="indicator"),
    CheckConstraint(
        "outcome NOT IN ('empty', 'not_available') OR indicator IS NOT NULL",
        name="indicator_required",
    ),
    CheckConstraint("outcome <> 'error' OR error_category IS NOT NULL", name="error_category"),
    CheckConstraint(
        "error_category IS NULL OR outcome IN ('error', 'partial')", name="error_only_on_failure"
    ),
    CheckConstraint(
        "outcome <> 'no_response' OR (indicator IS NULL AND error_category IS NULL"
        " AND row_count = 0)",
        name="no_diagnosis",
    ),
    CheckConstraint(
        "row_count >= 0 AND rejected_count >= 0 AND rejected_count <= row_count"
        " AND request_count >= 0 AND duration_ms >= 0",
        name="counts",
    ),
)
Index(
    "ix_snmp_queries_latest",
    snmp_queries.c.device_id,
    snmp_queries.c.mib_object,
    snmp_queries.c.started_at.desc(),
)

# --- Devices and identity ---------------------------------------------------

devices = Table(
    "devices",
    metadata,
    _id(),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("sys_name", String(NAME)),
    Column("sys_descr", String(DESCRIPTION)),
    Column("sys_object_id", String(NAME)),
    Column("sys_uptime", BigInteger),
    Column("enterprise_number", BigInteger),
    Column("chassis_id_subtype", SmallInteger),
    Column("chassis_id", String(NAME)),
    Column("vendor_name", String(NAME)),
    Column("vendor_status", String(16)),
    Column("model", String(NAME)),
    Column("software_version", String(NAME)),
    CheckConstraint("chassis_id_subtype BETWEEN 1 AND 7", name="chassis_subtype"),
    CheckConstraint(_in("vendor_status", VENDOR_STATUSES), name="vendor_status"),
    *_groups(*DEVICE_GROUPS, device_column="id"),
)

identity_resolutions = Table(
    "identity_resolutions",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("key_value", String(NAME), nullable=False),
    Column("status", String(16), nullable=False),
    *_groups(RESOLUTION_GROUP),
    UniqueConstraint("method", "key_value", "device_id"),
    CheckConstraint(_in("method", ("chassis-id", "address")), name="identity_method"),
    CheckConstraint(_in("status", RESOLUTION_STATUSES), name="resolution_status"),
    CheckConstraint("origin = 'inferred'", name="always_inferred"),
)

identity_conflicts = Table(
    "identity_conflicts",
    metadata,
    _id(),
    Column("key_method", String(16), nullable=False),
    Column("key_value", String(NAME), nullable=False),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("other_device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("evidence", JSONB, nullable=False),
    Column("query_id", BigInteger, ForeignKey("snmp_queries.id"), nullable=False),
    _ts("detected_at", nullable=False),
    Column("needs_review", Boolean, nullable=False, server_default=text("true")),
    UniqueConstraint("key_method", "key_value", "device_id", "other_device_id"),
    CheckConstraint(_in("key_method", ("chassis-id", "address")), name="key_method"),
    CheckConstraint("device_id <> other_device_id", name="two_devices"),
)

run_devices = Table(
    "run_devices",
    metadata,
    _id(),
    Column("run_id", BigInteger, ForeignKey("collection_runs.id"), nullable=False),
    Column("device_id", BigInteger, ForeignKey("devices.id")),
    Column("target_address", INET, nullable=False),
    Column("reached_via", String(8), nullable=False),
    Column("depth", SmallInteger, nullable=False),
    Column("first_query_id", BigInteger, ForeignKey("snmp_queries.id")),
    Column("answered", Boolean, nullable=False),
    Column("skip_reason", String(32)),
    Column("found_from_device_id", BigInteger, ForeignKey("devices.id")),
    UniqueConstraint("run_id", "target_address"),
    CheckConstraint(_in("reached_via", REACHED_VIA), name="reached_via"),
    CheckConstraint("depth >= 0", name="depth"),
    CheckConstraint(_in("skip_reason", SKIP_REASONS), name="skip_reason"),
    # Either the device it led to or a reason, never both.
    CheckConstraint("device_id IS NULL OR skip_reason IS NULL", name="device_or_reason"),
)

# --- Discovery configuration and credential (add-discovery-and-basic-inventory) --

snmp_credentials = Table(
    "snmp_credentials",
    metadata,
    _id(),
    Column("version", String(4), nullable=False),
    Column("v3_user", String(32)),
    Column("v3_level", String(16)),
    Column("v3_auth_protocol", String(16)),
    Column("v3_priv_protocol", String(16)),
    # Fernet token of a JSON object with the secret fields (design D5).
    Column("secret", LargeBinary, nullable=False),
    Column("key_id", String(32), nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    Column("active", Boolean, nullable=False),
    CheckConstraint(_in("version", CREDENTIAL_VERSIONS), name="version"),
    CheckConstraint(
        "(version = 'v2c'"
        " AND num_nonnulls(v3_user, v3_level, v3_auth_protocol, v3_priv_protocol) = 0)"
        " OR (version = 'v3' AND v3_user IS NOT NULL AND v3_level IS NOT NULL"
        " AND v3_auth_protocol IS NOT NULL)",
        name="v3_fields",
    ),
    CheckConstraint("key_id ~ '^[0-9a-f]{32}$'", name="key_id"),
)
# Only one active credential set (RF-01).
Index(
    "uq_snmp_credentials_one_active",
    snmp_credentials.c.active,
    unique=True,
    postgresql_where=text("active"),
)

discovery_settings = Table(
    "discovery_settings",
    metadata,
    Column("id", SmallInteger, primary_key=True),
    Column("seeds", ARRAY(INET), nullable=False, server_default=text("'{}'")),
    Column("allowed_ranges", ARRAY(CIDR), nullable=False, server_default=text("'{}'")),
    Column("exclusions", ARRAY(CIDR), nullable=False, server_default=text("'{}'")),
    Column("max_depth", SmallInteger, nullable=False),
    Column("follow_ip_mac", Boolean, nullable=False, server_default=text("false")),
    Column("max_candidates", Integer, nullable=False),
    Column("max_devices", Integer, nullable=False),
    Column("max_datagrams", Integer, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False, server_default=func.now()),
    CheckConstraint("id = 1", name="single_row"),
    CheckConstraint(
        "max_depth BETWEEN 0 AND 32 AND max_candidates >= 1 AND max_devices >= 1"
        " AND max_datagrams >= 1",
        name="limits",
    ),
)

# --- Administrator authentication (add-admin-authentication) ----------------

USERNAME_PATTERN = "^[A-Za-z0-9._-]{1,64}$"

# At most one administrator: a CHECK on a constant key (design D2).
admin_account = Table(
    "admin_account",
    metadata,
    Column("id", SmallInteger, primary_key=True),
    Column("username", String(64), nullable=False),
    Column("password_hash", String(255), nullable=False),
    _ts("created_at", nullable=False),
    _ts("password_changed_at", nullable=False),
    CheckConstraint("id = 1", name="single_row"),
    CheckConstraint(f"username ~ '{USERNAME_PATTERN}'", name="username"),
)

# Server-side sessions, stored by the SHA-256 of the token (design D3).
sessions = Table(
    "sessions",
    metadata,
    _id(),
    Column("token_hash", String(64), nullable=False, unique=True),
    _ts("created_at", nullable=False),
    _ts("last_used_at", nullable=False),
    _ts("expires_at", nullable=False),
    Column("source_address", INET),
    CheckConstraint("token_hash ~ '^[0-9a-f]{64}$'", name="token_hash"),
    CheckConstraint("last_used_at >= created_at AND expires_at > created_at", name="times"),
)

# Login attempts per source address, for the guessing limit (design D7).
login_attempts = Table(
    "login_attempts",
    metadata,
    _id(),
    _ts("at", nullable=False),
    Column("source_address", INET, nullable=False),
    Column("succeeded", Boolean, nullable=False),
)
Index("ix_login_attempts_source_at", login_attempts.c.source_address, login_attempts.c.at)

# --- Observations -----------------------------------------------------------

interfaces = Table(
    "interfaces",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("if_index", Integer, nullable=False),
    Column("if_descr", String(DESCRIPTION)),
    Column("if_type", Integer),
    Column("if_speed", BigInteger),
    Column("phys_address", MACADDR),
    Column("admin_status", SmallInteger),
    Column("oper_status", SmallInteger),
    Column("last_change", BigInteger),
    Column("if_name", String(NAME)),
    Column("if_alias", String(DESCRIPTION)),
    Column("if_high_speed", BigInteger),
    Column("speed_bps", BigInteger),
    UniqueConstraint("device_id", "if_index"),
    UniqueConstraint("id", "device_id"),
    CheckConstraint(f"if_index BETWEEN 1 AND {IF_INDEX_MAX}", name="if_index"),
    *_groups(*INTERFACE_GROUPS),
)


def _interface_fk(table: str, column: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        [column, "device_id"],
        ["interfaces.id", "interfaces.device_id"],
        name=f"fk_{table}_{column}",
    )


device_addresses = Table(
    "device_addresses",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("address", INET, nullable=False),
    Column("source", String(16), nullable=False),
    Column("if_index", Integer),
    Column("interface_id", BigInteger),
    # One row per source: the address table and a management connection keep
    # their own provenance.
    UniqueConstraint("device_id", "address", "source"),
    CheckConstraint(_in("source", ADDRESS_SOURCES), name="source"),
    _interface_fk("device_addresses", "interface_id"),
    *_groups(ADDRESS_GROUP),
)

neighbor_entries = Table(
    "neighbor_entries",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("protocol", String(8), nullable=False),
    Column("local_port_num", Integer, nullable=False),
    Column("remote_index", Integer, nullable=False),
    Column("remote_chassis_id_subtype", SmallInteger),
    Column("remote_chassis_id", String(NAME)),
    Column("remote_port_id_subtype", SmallInteger),
    Column("remote_port_id", String(NAME)),
    Column("remote_sys_name", String(NAME)),
    Column("remote_port_desc", String(DESCRIPTION)),
    Column("remote_sys_desc", String(DESCRIPTION)),
    Column("remote_capabilities", String(NAME)),
    Column("man_addresses", ARRAY(INET)),
    Column("local_port_id_subtype", SmallInteger),
    Column("local_port_id", String(NAME)),
    Column("local_interface_id", BigInteger),
    Column("local_map_failure", String(CATEGORY)),
    UniqueConstraint("device_id", "protocol", "local_port_num", "remote_index"),
    CheckConstraint(_in("protocol", ("lldp", "cdp")), name="protocol"),
    _interface_fk("neighbor_entries", "local_interface_id"),
    *_groups(*NEIGHBOR_GROUPS),
)

ip_mac_entries = Table(
    "ip_mac_entries",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("if_index", Integer, nullable=False),
    Column("ip_address", INET, nullable=False),
    Column("mac_address", MACADDR, nullable=False),
    Column("entry_type", String(16), nullable=False),
    Column("interface_id", BigInteger),
    UniqueConstraint("device_id", "if_index", "ip_address"),
    CheckConstraint(_in("entry_type", IP_MAC_TYPES), name="entry_type"),
    _interface_fk("ip_mac_entries", "interface_id"),
    *_groups(IP_MAC_GROUP),
)

# Correlation of forwarding entries with IP-MAC entries and search by address
# (add-host-location D4).
Index("ix_ip_mac_entries_mac_address", ip_mac_entries.c.mac_address)
Index("ix_ip_mac_entries_ip_address", ip_mac_entries.c.ip_address)

BRIDGE_PORT_MAX = 65535

fdb_entries = Table(
    "fdb_entries",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    # NULL for BRIDGE-MIB entries, which have no filtering database.
    Column("fdb_id", BigInteger),
    Column("mac_address", MACADDR, nullable=False),
    Column("bridge_port", Integer, nullable=False),
    Column("if_index", Integer),
    Column("interface_id", BigInteger),
    Column("port_failure", String(CATEGORY)),
    Column("vlan_id", SmallInteger),
    Column("vlan_failure", String(CATEGORY)),
    Column("port_if_index", Integer),
    Column("port_interface_id", BigInteger),
    Column("stack_failure", String(CATEGORY)),
    # The bridge port is part of the key: a MAC address that moves to another
    # port of the same switch gets a row of its own (D3, D8).
    UniqueConstraint(
        "device_id", "fdb_id", "mac_address", "bridge_port", postgresql_nulls_not_distinct=True
    ),
    CheckConstraint("fdb_id IS NULL OR fdb_id BETWEEN 0 AND 4294967295", name="fdb_id"),
    CheckConstraint(f"bridge_port BETWEEN 0 AND {BRIDGE_PORT_MAX}", name="bridge_port"),
    CheckConstraint(f"if_index IS NULL OR if_index BETWEEN 1 AND {IF_INDEX_MAX}", name="if_index"),
    CheckConstraint(
        f"port_if_index IS NULL OR port_if_index BETWEEN 1 AND {IF_INDEX_MAX}",
        name="port_if_index",
    ),
    CheckConstraint("vlan_id IS NULL OR vlan_id BETWEEN 1 AND 4094", name="vlan_id"),
    CheckConstraint(_in("port_failure", PORT_FAILURES), name="port_failure"),
    CheckConstraint(_in("vlan_failure", VLAN_FAILURES), name="vlan_failure"),
    CheckConstraint(_in("stack_failure", STACK_FAILURES), name="stack_failure"),
    # A translation either gives its value or says why it could not.
    CheckConstraint("port_failure IS NULL OR interface_id IS NULL", name="port_value_or_failure"),
    CheckConstraint("vlan_failure IS NULL OR vlan_id IS NULL", name="vlan_value_or_failure"),
    _interface_fk("fdb_entries", "interface_id"),
    _interface_fk("fdb_entries", "port_interface_id"),
    *_groups(*FDB_GROUPS),
)
Index("ix_fdb_entries_mac_address", fdb_entries.c.mac_address)

fdb_attempts = Table(
    "fdb_attempts",
    metadata,
    _id(),
    Column("run_id", BigInteger, ForeignKey("collection_runs.id"), nullable=False),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("status", String(16), nullable=False),
    # The forwarding table query, when one was sent.
    Column("query_id", BigInteger),
    # The limit that skipped the walk, or another short reason; no host data.
    Column("detail", String(CATEGORY)),
    _ts("recorded_at", nullable=False),
    UniqueConstraint("run_id", "device_id"),
    CheckConstraint(_in("status", FDB_ATTEMPT_STATUSES), name="status"),
    CheckConstraint(
        "status NOT IN ('complete', 'partial', 'not_available') OR query_id IS NOT NULL",
        name="query_required",
    ),
    # An error without a query (an isolated failure before the walk) says why
    # with a fixed code (D17).
    CheckConstraint(
        "status <> 'error' OR query_id IS NOT NULL OR detail IS NOT NULL", name="error_detail"
    ),
    CheckConstraint("status NOT IN ('skipped', 'not_bridge') OR query_id IS NULL", name="no_query"),
    CheckConstraint("status <> 'skipped' OR detail IS NOT NULL", name="skip_detail"),
    # The query belongs to the same device and to the same run.
    ForeignKeyConstraint(
        ["query_id", "device_id"],
        ["snmp_queries.id", "snmp_queries.device_id"],
        name="fk_fdb_attempts_query_device",
    ),
    ForeignKeyConstraint(
        ["query_id", "run_id"],
        ["snmp_queries.id", "snmp_queries.run_id"],
        name="fk_fdb_attempts_query_run",
    ),
)

aggregate_members = Table(
    "aggregate_members",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("aggregate_interface_id", BigInteger, nullable=False),
    Column("member_if_index", Integer, nullable=False),
    Column("member_interface_id", BigInteger),
    # Named: the conventional name would pass PostgreSQL's 63-character limit.
    UniqueConstraint(
        "device_id", "aggregate_interface_id", "member_if_index", name="uq_aggregate_members_member"
    ),
    CheckConstraint(f"member_if_index BETWEEN 1 AND {IF_INDEX_MAX}", name="member_if_index"),
    _interface_fk("aggregate_members", "aggregate_interface_id"),
    _interface_fk("aggregate_members", "member_interface_id"),
    *_groups(AGGREGATE_MEMBER_GROUP),
)

evaluation_snapshots = Table(
    "evaluation_snapshots",
    metadata,
    _id(),
    Column("run_id", BigInteger, ForeignKey("collection_runs.id"), nullable=False, unique=True),
    _ts("created_at", nullable=False),
    Column("schema_version", Integer, nullable=False),
    Column("content", JSONB, nullable=False),
)


# --- Interface polling (add-interface-polling) ------------------------------

COUNTER32_MAX = 2**32 - 1
COUNTER64_MAX = 2**64 - 1
SAMPLE_STATUSES = ("ok", "partial", "not_available")
# ifOperStatus values defined by IF-MIB: up(1) .. lowerLayerDown(7).
OPER_STATUS_RANGE = (1, 7)
SAMPLE_COUNTERS = (
    "in_octets",
    "out_octets",
    "in_errors",
    "out_errors",
    "in_discards",
    "out_discards",
)
SAMPLE_VALUES = (*SAMPLE_COUNTERS, "oper_status", "discontinuity_time")


# At most one polling run pending or running, alongside discovery runs (D2).
Index(
    "uq_collection_runs_one_active_polling",
    text("(true)"),
    unique=True,
    postgresql_where=text("status IN ('pending', 'running') AND kind = 'polling'"),
)

# One row per monitoring period of an interface: the selection (D1).
monitored_interfaces = Table(
    "monitored_interfaces",
    metadata,
    _id(),
    Column("interface_id", BigInteger, nullable=False),
    Column("device_id", BigInteger, nullable=False),
    _ts("selected_at", nullable=False),
    _ts("ended_at"),
    Column("counter_width", SmallInteger),
    _interface_fk("monitored_interfaces", "interface_id"),
    UniqueConstraint("id", "interface_id"),
    CheckConstraint("counter_width IN (32, 64)", name="counter_width"),
    CheckConstraint("ended_at IS NULL OR ended_at >= selected_at", name="period"),
)
# One active selection per interface (D1).
Index(
    "uq_monitored_interfaces_one_active",
    monitored_interfaces.c.interface_id,
    unique=True,
    postgresql_where=text("ended_at IS NULL"),
)


def _counter_check(column: str, maximum: int) -> str:
    return f"{column} IS NULL OR {column} BETWEEN 0 AND {maximum}"


# Raw samples of one polling cycle (D5). Never updated: they carry no
# provenance groups, and their first and last seen time is ``sampled_at``.
interface_samples = Table(
    "interface_samples",
    metadata,
    _id(),
    Column("run_id", BigInteger, nullable=False),
    Column("query_id", BigInteger, nullable=False),
    Column("device_id", BigInteger, nullable=False),
    Column("interface_id", BigInteger, nullable=False),
    Column("selection_id", BigInteger, nullable=False),
    _ts("sampled_at", nullable=False),
    Column("sys_uptime", BigInteger),
    Column("counter_width", SmallInteger, nullable=False),
    # Counter64 does not fit a signed BIGINT.
    Column("in_octets", Numeric(20, 0)),
    Column("out_octets", Numeric(20, 0)),
    Column("in_errors", BigInteger),
    Column("out_errors", BigInteger),
    Column("in_discards", BigInteger),
    Column("out_discards", BigInteger),
    Column("oper_status", SmallInteger),
    Column("discontinuity_time", BigInteger),
    # Copied from the inventory when the cycle was created (D5).
    Column("speed_bps", BigInteger),
    Column("if_type", Integer),
    Column("speed_query_id", BigInteger),
    Column("status", String(16), nullable=False),
    ForeignKeyConstraint(
        ["query_id", "device_id"],
        ["snmp_queries.id", "snmp_queries.device_id"],
        name="fk_interface_samples_query_device",
    ),
    ForeignKeyConstraint(
        ["query_id", "run_id"],
        ["snmp_queries.id", "snmp_queries.run_id"],
        name="fk_interface_samples_query_run",
    ),
    _interface_fk("interface_samples", "interface_id"),
    ForeignKeyConstraint(
        ["selection_id", "interface_id"],
        ["monitored_interfaces.id", "monitored_interfaces.interface_id"],
        name="fk_interface_samples_selection",
    ),
    ForeignKeyConstraint(
        ["speed_query_id", "device_id"],
        ["snmp_queries.id", "snmp_queries.device_id"],
        name="fk_interface_samples_speed_query",
    ),
    CheckConstraint(_in("status", SAMPLE_STATUSES), name="status"),
    CheckConstraint("counter_width IN (32, 64)", name="counter_width"),
    CheckConstraint(
        f"({_counter_check('in_octets', COUNTER64_MAX)})"
        f" AND ({_counter_check('out_octets', COUNTER64_MAX)})"
        f" AND (counter_width = 64 OR (({_counter_check('in_octets', COUNTER32_MAX)})"
        f" AND ({_counter_check('out_octets', COUNTER32_MAX)})))",
        name="octets_range",
    ),
    CheckConstraint(
        " AND ".join(
            f"({_counter_check(c, COUNTER32_MAX)})"
            for c in ("in_errors", "out_errors", "in_discards", "out_discards")
        ),
        name="events_range",
    ),
    CheckConstraint(
        f"({_counter_check('sys_uptime', COUNTER32_MAX)})"
        f" AND ({_counter_check('discontinuity_time', COUNTER32_MAX)})",
        name="timeticks_range",
    ),
    CheckConstraint(
        f"oper_status IS NULL OR oper_status BETWEEN {OPER_STATUS_RANGE[0]}"
        f" AND {OPER_STATUS_RANGE[1]}",
        name="oper_status",
    ),
    CheckConstraint("speed_bps IS NULL OR speed_bps >= 0", name="speed"),
    # ok: every object present; not_available: no counter at all (D5).
    CheckConstraint(
        "status <> 'ok' OR num_nulls(" + ", ".join(SAMPLE_VALUES) + ") = 0",
        name="ok_complete",
    ),
    CheckConstraint(
        "status <> 'not_available' OR num_nonnulls(" + ", ".join(SAMPLE_COUNTERS) + ") = 0",
        name="not_available_empty",
    ),
)
Index(
    "ix_interface_samples_interface_time",
    interface_samples.c.interface_id,
    interface_samples.c.sampled_at,
)

# Agent restarts detected by a cycle, and their later check (D9). ``interfaces``
# holds, for every actively selected interface of the device, the ifIndex,
# ifName and ifDescr the inventory had when the restart was detected;
# ``results`` the outcome of the check per interface (same or changed).
agent_restarts = Table(
    "agent_restarts",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    _ts("detected_at", nullable=False),
    Column("run_id", BigInteger, nullable=False),
    Column("query_id", BigInteger, nullable=False),
    Column("interfaces", JSONB, nullable=False),
    _ts("checked_at"),
    Column("if_table_query_id", BigInteger),
    Column("if_xtable_query_id", BigInteger),
    Column("results", JSONB(none_as_null=True)),
    ForeignKeyConstraint(
        ["query_id", "device_id"],
        ["snmp_queries.id", "snmp_queries.device_id"],
        name="fk_agent_restarts_query_device",
    ),
    ForeignKeyConstraint(
        ["query_id", "run_id"],
        ["snmp_queries.id", "snmp_queries.run_id"],
        name="fk_agent_restarts_query_run",
    ),
    ForeignKeyConstraint(
        ["if_table_query_id", "device_id"],
        ["snmp_queries.id", "snmp_queries.device_id"],
        name="fk_agent_restarts_if_table_query",
    ),
    ForeignKeyConstraint(
        ["if_xtable_query_id", "device_id"],
        ["snmp_queries.id", "snmp_queries.device_id"],
        name="fk_agent_restarts_if_xtable_query",
    ),
    CheckConstraint("(checked_at IS NULL) = (results IS NULL)", name="checked_with_results"),
    CheckConstraint(
        "checked_at IS NULL OR (if_table_query_id IS NOT NULL AND checked_at >= detected_at)",
        name="check_sources",
    ),
)


# --- Flow traffic analysis (add-sflow-analysis D6, add-netflow-v5-input D4-D8) --

SFLOW_DIMENSIONS = ("sender", "receiver", "protocol")
FLOW_PROTOCOLS = ("sflow/5", "netflow/5")
SFLOW_DROP_REASONS = (
    "too_large",
    "rate_limited",
    "malformed",
    "other_protocol",
    "unknown_agent",
    "ambiguous_agent",
    "unknown_exporter",
    "out_of_scope",
    "store_unavailable",
)
SFLOW_PROTOCOL_LABELS = ("sflow/4", "sflow/2", "netflow/5", "netflow/9", "ipfix/10", "unknown")
SFLOW_ESTIMATE_METHOD = "sflow-sample-scaling"
NETFLOW_SAMPLED_METHOD = "netflow-sample-scaling"
NETFLOW_COUNTED_METHOD = "netflow-exporter-count"
NETFLOW_APPORTIONED_METHOD = "netflow-uniform-apportioning"
SFLOW_ATTRIBUTION = "sflow-agent-address"
NETFLOW_ATTRIBUTIONS = ("netflow-port-assignment", "netflow-source-address")
FLOW_BASES = ("sampled", "counted", "apportioned")
# The origin and method of each (protocol, basis) of a stored value (add-netflow-v5-input D7).
FLOW_VALUE_METHODS: dict[tuple[str, str], tuple[str, str]] = {
    ("sflow/5", "sampled"): ("inferred", SFLOW_ESTIMATE_METHOD),
    ("netflow/5", "sampled"): ("inferred", NETFLOW_SAMPLED_METHOD),
    ("netflow/5", "counted"): ("observed", NETFLOW_COUNTED_METHOD),
    ("netflow/5", "apportioned"): ("inferred", NETFLOW_APPORTIONED_METHOD),
}
FLOW_VALUE_METHOD_NAMES = (
    SFLOW_ESTIMATE_METHOD,
    NETFLOW_SAMPLED_METHOD,
    NETFLOW_COUNTED_METHOD,
    NETFLOW_APPORTIONED_METHOD,
)
# The protocol a drop may carry, per reason (add-netflow-v5-input D4): sFlow drops
# keep '' as before; NetFlow drops name netflow/5.
_DROP_PROTOCOLS: dict[str, tuple[str, ...]] = {
    "other_protocol": SFLOW_PROTOCOL_LABELS,
    "unknown_agent": ("",),
    "ambiguous_agent": ("",),
    "unknown_exporter": ("netflow/5",),
    "out_of_scope": ("", "netflow/5"),
    "malformed": ("", "netflow/5"),
    "rate_limited": ("", "netflow/5"),
    "too_large": ("",),
    "store_unavailable": ("",),
}
OTHER_KEY = "other"
KEY_LENGTH = 64

# The source of flow data (data-provenance delta): one row per device,
# protocol, exporter address, listen port and interval. For sFlow the exporter
# address is the agent address of the datagram and the attribution is observed,
# with no listen port; for NetFlow it is the address the device was attributed
# by, and the attribution is inferred, with its port and evidence
# (add-netflow-v5-input D5). The UDP source address is the last one seen and is
# unreliable (add-sflow-analysis D3).
flow_receptions = Table(
    "flow_receptions",
    metadata,
    _id(),
    Column("device_id", BigInteger, ForeignKey("devices.id"), nullable=False),
    Column("protocol", String(16), nullable=False),
    Column("exporter_address", INET, nullable=False),
    Column("listen_port", Integer),
    Column("source_address", INET),
    _ts("interval_start", nullable=False),
    Column("interval_seconds", Integer, nullable=False),
    Column("datagrams", BigInteger, nullable=False),
    Column("sequence_gaps", BigInteger, nullable=False, server_default=text("0")),
    Column("skipped", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    _ts("first_received_at", nullable=False),
    _ts("last_received_at", nullable=False),
    Column("key_limit", Boolean, nullable=False, server_default=text("false")),
    Column("attribution_method", String(32), nullable=False),
    Column("attribution_origin", String(16), nullable=False),
    Column("attribution_evidence", JSONB, nullable=False, server_default=text("'{}'::jsonb")),
    Column("flows", BigInteger, nullable=False, server_default=text("0")),
    Column("lost_flows", BigInteger, nullable=False, server_default=text("0")),
    Column("out_of_order", BigInteger, nullable=False, server_default=text("0")),
    Column("exporter_restarts", BigInteger, nullable=False, server_default=text("0")),
    Column("clock_offset_ms", BigInteger),
    Column("assignment_mismatch", BigInteger, nullable=False, server_default=text("0")),
    UniqueConstraint(
        "device_id",
        "protocol",
        "exporter_address",
        "listen_port",
        "interval_start",
        name="uq_flow_receptions_reception_key",
        postgresql_nulls_not_distinct=True,
    ),
    UniqueConstraint("id", "device_id", name="uq_flow_receptions_id_device_id"),
    CheckConstraint("interval_seconds BETWEEN 60 AND 3600", name="interval_seconds"),
    CheckConstraint(
        "datagrams >= 1 AND sequence_gaps >= 0 AND flows >= 0 AND lost_flows >= 0"
        " AND out_of_order >= 0 AND exporter_restarts >= 0 AND assignment_mismatch >= 0",
        name="counts",
    ),
    CheckConstraint("last_received_at >= first_received_at", name="receive_order"),
    CheckConstraint(_in("protocol", FLOW_PROTOCOLS), name="protocol"),
    CheckConstraint(
        f"(protocol = 'sflow/5' AND attribution_method = '{SFLOW_ATTRIBUTION}'"
        " AND attribution_origin = 'observed' AND listen_port IS NULL)"
        f" OR (protocol = 'netflow/5' AND {_in('attribution_method', NETFLOW_ATTRIBUTIONS)}"
        " AND attribution_origin = 'inferred' AND listen_port IS NOT NULL"
        " AND listen_port BETWEEN 1 AND 65535"
        " AND attribution_evidence <> '{}'::jsonb)",
        name="attribution",
    ),
    CheckConstraint(
        "(protocol = 'netflow/5' AND sequence_gaps = 0 AND assignment_mismatch = 0)"
        " OR (protocol = 'sflow/5' AND flows = 0 AND lost_flows = 0 AND out_of_order = 0"
        " AND exporter_restarts = 0 AND clock_offset_ms IS NULL)",
        name="protocol_counts",
    ),
)
Index(
    "ix_flow_receptions_interval_start",
    flow_receptions.c.interval_start,
)
sflow_receptions = flow_receptions  # its name before add-netflow-v5-input


def _reception_fk(table: str) -> ForeignKeyConstraint:
    return ForeignKeyConstraint(
        ["reception_id", "device_id"],
        ["flow_receptions.id", "flow_receptions.device_id"],
        name=f"fk_{table}_reception",
        ondelete="CASCADE",
    )


def _estimate_checks(prefixes: tuple[str, ...]) -> list[CheckConstraint]:
    checks = []
    for p in prefixes:
        checks.append(
            CheckConstraint(
                f"{p}bytes >= 0 AND {p}frames >= 0 AND {p}samples >= 0 AND {p}variance >= 0"
                f" AND {p}flows >= 0",
                name=f"{p or 'estimate_'}values",
            )
        )
    return checks


def _value_checks() -> list[CheckConstraint]:
    """Each basis with its fixed origin and method (add-netflow-v5-input D7)."""
    return [
        CheckConstraint(_in("basis", FLOW_BASES), name="basis"),
        CheckConstraint(_in("method", FLOW_VALUE_METHOD_NAMES), name="method"),
        CheckConstraint(
            "(basis = 'sampled' AND origin = 'inferred'"
            f" AND method IN ('{SFLOW_ESTIMATE_METHOD}', '{NETFLOW_SAMPLED_METHOD}'))"
            " OR (basis = 'counted' AND origin = 'observed'"
            f" AND method = '{NETFLOW_COUNTED_METHOD}' AND NOT apportioned)"
            " OR (basis = 'apportioned' AND origin = 'inferred'"
            f" AND method = '{NETFLOW_APPORTIONED_METHOD}')",
            name="provenance",
        ),
    ]


def _rates_check(extra: str = "") -> CheckConstraint:
    return CheckConstraint(
        "((basis = 'sampled' AND min_rate >= 1 AND max_rate >= min_rate)"
        " OR (basis <> 'sampled' AND min_rate = 0 AND max_rate = 0))" + extra,
        name="rates",
    )


# Values per interface of a reception, traffic interval and basis (D5, D7, D8).
# ``interval_start`` is the traffic interval when it is not the reception's own
# (a late part of a NetFlow flow); NULL means the reception's interval. Evidence
# is built when reading from the stored samples, flows, rates, drops and variance.
traffic_interface_aggregates = Table(
    "traffic_interface_aggregates",
    metadata,
    _id(),
    Column("reception_id", BigInteger, nullable=False),
    Column("device_id", BigInteger, nullable=False),
    _ts("interval_start"),
    Column("basis", String(16), nullable=False, server_default=text("'sampled'")),
    Column("if_index", Integer, nullable=False),
    Column("interface_id", BigInteger),
    Column("in_bytes", BigInteger, nullable=False),
    Column("in_frames", BigInteger, nullable=False),
    Column("in_samples", Integer, nullable=False),
    Column("in_variance", Double, nullable=False),
    Column("in_flows", BigInteger, nullable=False, server_default=text("0")),
    Column("out_bytes", BigInteger, nullable=False),
    Column("out_frames", BigInteger, nullable=False),
    Column("out_samples", Integer, nullable=False),
    Column("out_variance", Double, nullable=False),
    Column("out_flows", BigInteger, nullable=False, server_default=text("0")),
    Column("min_rate", BigInteger, nullable=False),
    Column("max_rate", BigInteger, nullable=False),
    Column("drops", BigInteger, nullable=False, server_default=text("0")),
    Column("apportioned", Boolean, nullable=False, server_default=text("false")),
    Column("origin", String(16), nullable=False),
    Column("method", String(64), nullable=False),
    _reception_fk("traffic_interface_aggregates"),
    _interface_fk("traffic_interface_aggregates", "interface_id"),
    UniqueConstraint(
        "reception_id",
        "interval_start",
        "basis",
        "if_index",
        name="uq_traffic_interface_aggregates_reception_if_index",
        postgresql_nulls_not_distinct=True,
    ),
    CheckConstraint(f"if_index BETWEEN 1 AND {IF_INDEX_MAX}", name="if_index"),
    *_estimate_checks(("in_", "out_")),
    _rates_check(" AND drops >= 0"),
    *_value_checks(),
)

# Top senders, receivers and protocols of a reception, traffic interval and
# basis; ``other`` holds the rest of the dimension (D8).
traffic_top_aggregates = Table(
    "traffic_top_aggregates",
    metadata,
    _id(),
    Column("reception_id", BigInteger, nullable=False),
    Column("device_id", BigInteger, nullable=False),
    _ts("interval_start"),
    Column("basis", String(16), nullable=False, server_default=text("'sampled'")),
    Column("dimension", String(16), nullable=False),
    Column("key", String(KEY_LENGTH), nullable=False),
    Column("bytes", BigInteger, nullable=False),
    Column("frames", BigInteger, nullable=False),
    Column("samples", Integer, nullable=False),
    Column("variance", Double, nullable=False),
    Column("flows", BigInteger, nullable=False, server_default=text("0")),
    Column("min_rate", BigInteger, nullable=False),
    Column("max_rate", BigInteger, nullable=False),
    Column("apportioned", Boolean, nullable=False, server_default=text("false")),
    Column("origin", String(16), nullable=False),
    Column("method", String(64), nullable=False),
    _reception_fk("traffic_top_aggregates"),
    UniqueConstraint(
        "reception_id",
        "interval_start",
        "basis",
        "dimension",
        "key",
        name="uq_traffic_top_aggregates_reception_key",
        postgresql_nulls_not_distinct=True,
    ),
    CheckConstraint(_in("dimension", SFLOW_DIMENSIONS), name="dimension"),
    *_estimate_checks(("",)),
    _rates_check(),
    *_value_checks(),
)

# The last counter sample of each interface of an agent and interval (D7, D8):
# the device's own counters, pushed instead of polled, hence observed.
sflow_counter_samples = Table(
    "sflow_counter_samples",
    metadata,
    _id(),
    Column("reception_id", BigInteger, nullable=False),
    Column("device_id", BigInteger, nullable=False),
    Column("if_index", Integer, nullable=False),
    Column("interface_id", BigInteger),
    _ts("received_at", nullable=False),
    Column("sequence", BigInteger, nullable=False),
    Column("if_speed", Numeric(20, 0), nullable=False),
    Column("in_octets", Numeric(20, 0), nullable=False),
    Column("out_octets", Numeric(20, 0), nullable=False),
    Column("in_errors", BigInteger, nullable=False),
    Column("out_errors", BigInteger, nullable=False),
    Column("in_discards", BigInteger, nullable=False),
    Column("out_discards", BigInteger, nullable=False),
    Column("if_status", SmallInteger, nullable=False),
    Column("origin", String(16), nullable=False),
    _reception_fk("sflow_counter_samples"),
    _interface_fk("sflow_counter_samples", "interface_id"),
    UniqueConstraint(
        "reception_id", "if_index", name="uq_sflow_counter_samples_reception_if_index"
    ),
    CheckConstraint(f"if_index BETWEEN 1 AND {IF_INDEX_MAX}", name="if_index"),
    CheckConstraint(
        f"in_octets BETWEEN 0 AND {COUNTER64_MAX} AND out_octets BETWEEN 0 AND {COUNTER64_MAX}"
        f" AND if_speed BETWEEN 0 AND {COUNTER64_MAX}",
        name="octets_range",
    ),
    CheckConstraint(
        " AND ".join(
            f"{c} BETWEEN 0 AND {COUNTER32_MAX}"
            for c in ("in_errors", "out_errors", "in_discards", "out_discards")
        ),
        name="events_range",
    ),
    CheckConstraint("if_status BETWEEN 0 AND 3", name="if_status"),
    CheckConstraint("origin = 'observed'", name="always_observed"),
)
Index(
    "ix_sflow_counter_samples_device_if_index",
    sflow_counter_samples.c.device_id,
    sflow_counter_samples.c.if_index,
    sflow_counter_samples.c.received_at,
)

# Dropped datagrams per interval, reason, protocol and listen port, counts only:
# no address, no device, no byte (add-sflow-analysis D3). ``protocol`` is the
# label of ``other_protocol`` drops (D14), ``netflow/5`` for NetFlow drops and
# '' for sFlow ones; ``listen_port`` is recorded for NetFlow drops
# (add-netflow-v5-input D4).
flow_drops = Table(
    "flow_drops",
    metadata,
    _id(),
    _ts("interval_start", nullable=False),
    Column("interval_seconds", Integer, nullable=False),
    Column("reason", String(32), nullable=False),
    Column("protocol", String(16), nullable=False, server_default=text("''")),
    Column("listen_port", Integer),
    Column("count", BigInteger, nullable=False),
    UniqueConstraint(
        "interval_start",
        "reason",
        "protocol",
        "listen_port",
        name="uq_flow_drops_interval_reason_protocol",
        postgresql_nulls_not_distinct=True,
    ),
    CheckConstraint(_in("reason", SFLOW_DROP_REASONS), name="reason"),
    CheckConstraint(
        " OR ".join(
            f"(reason = '{reason}' AND {_in('protocol', protocols)})"
            for reason, protocols in _DROP_PROTOCOLS.items()
        ),
        name="protocol",
    ),
    CheckConstraint(
        "listen_port IS NULL OR (protocol = 'netflow/5' AND listen_port BETWEEN 1 AND 65535)",
        name="listen_port",
    ),
    CheckConstraint("count >= 1", name="count"),
    CheckConstraint("interval_seconds BETWEEN 60 AND 3600", name="interval_seconds"),
)
sflow_drops = flow_drops  # its name before add-netflow-v5-input


# --- ORM classes ------------------------------------------------------------


class Base(DeclarativeBase):
    metadata = metadata


class CollectionRun(Base):
    __table__ = collection_runs


class SnmpQuery(Base):
    __table__ = snmp_queries


class Device(Base):
    __table__ = devices


class IdentityResolution(Base):
    __table__ = identity_resolutions


class IdentityConflict(Base):
    __table__ = identity_conflicts


class RunDevice(Base):
    __table__ = run_devices


class Interface(Base):
    __table__ = interfaces


class DeviceAddress(Base):
    __table__ = device_addresses


class NeighborEntry(Base):
    __table__ = neighbor_entries


class IpMacEntry(Base):
    __table__ = ip_mac_entries


class FdbEntry(Base):
    __table__ = fdb_entries


class FdbAttempt(Base):
    __table__ = fdb_attempts


class AggregateMember(Base):
    __table__ = aggregate_members


class EvaluationSnapshot(Base):
    __table__ = evaluation_snapshots


class SnmpCredentialRow(Base):
    __table__ = snmp_credentials


class DiscoverySettingsRow(Base):
    __table__ = discovery_settings


class AdminAccountRow(Base):
    __table__ = admin_account


class SessionRow(Base):
    __table__ = sessions


class LoginAttemptRow(Base):
    __table__ = login_attempts


class MonitoredInterfaceRow(Base):
    __table__ = monitored_interfaces


class InterfaceSampleRow(Base):
    __table__ = interface_samples


class AgentRestartRow(Base):
    __table__ = agent_restarts

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Host location (add-host-location, data model).

- ``fdb_entries``: learned forwarding entries, keyed by device, filtering
  database, MAC address and bridge port (nulls not distinct), with the groups
  ``entry``, ``port_map``, ``vlan_map`` and ``stack_map`` (design D3, D16).
- ``fdb_attempts``: the forwarding-table attempt of each device in a run
  (design D17); its query belongs to the same device and run.
- ``aggregate_members``: aggregate-member relations read from ``ifStackTable``,
  observed (design D16).
- Indexes on ``ip_mac_entries (mac_address)`` and ``(ip_address)`` (design D4).

Additive: existing data is unchanged. Downgrade drops the tables and indexes.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-06
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None

CATEGORY = 64
IF_INDEX_MAX = 2147483647
PORT_FAILURES = ("bridge_port_zero", "bridge_port_not_mapped", "interface_unknown")
VLAN_FAILURES = ("bridge_mib", "fdb_id_not_mapped", "fdb_id_shared", "vlan_table_unavailable")
STACK_FAILURES = (
    "stack_branch_ambiguous",
    "stack_table_unavailable",
    "stack_incomplete",
    "lower_layer_unknown",
    "stack_loop",
)
ATTEMPT_STATUSES = (
    "complete",
    "partial",
    "no_response",
    "skipped",
    "error",
    "not_available",
    "not_bridge",
)
_CORE = ("origin", "first_seen_at", "first_query_id", "last_seen_at", "last_query_id")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _group(table: str, tag: str, *, prefixed: bool = True, required: bool = False) -> list:
    """Columns and constraints of one provenance group, as of this revision
    (``netscanner.store.groups.provenance_group``)."""

    def c(suffix: str) -> str:
        return f"{tag}_{suffix}" if prefixed else suffix

    nullable = not required
    items: list = [
        sa.Column(c("origin"), sa.String(16), nullable=nullable),
        sa.Column(c("method"), sa.String(64), nullable=True),
        sa.Column(c("evidence"), postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column(c("first_seen_at"), sa.DateTime(timezone=True), nullable=nullable),
        sa.Column(c("first_query_id"), sa.BigInteger(), nullable=nullable),
        sa.Column(c("last_seen_at"), sa.DateTime(timezone=True), nullable=nullable),
        sa.Column(c("last_query_id"), sa.BigInteger(), nullable=nullable),
        sa.Column(c("last_complete_query_id"), sa.BigInteger(), nullable=True),
        sa.Column(
            c("carried"),
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            f"{c('origin')} IN ('observed', 'inferred')", name=f"ck_{table}_{tag}_origin"
        ),
        sa.CheckConstraint(
            f"num_nulls({', '.join(c(s) for s in _CORE)}) = 0 OR "
            f"(num_nulls({', '.join(c(s) for s in (*_CORE, 'method', 'evidence'))}) = 7 "
            f"AND {c('last_complete_query_id')} IS NULL)",
            name=f"ck_{table}_{tag}_all_or_none",
        ),
        sa.CheckConstraint(
            f"{c('origin')} <> 'inferred' OR ({c('method')} IS NOT NULL AND "
            f"{c('evidence')} IS NOT NULL AND "
            f"jsonb_path_exists({c('evidence')}, '$.inputs[*].snapshot'))",
            name=f"ck_{table}_{tag}_inferred",
        ),
        sa.CheckConstraint(
            f"{c('evidence')} IS NULL OR {c('method')} IS NOT NULL",
            name=f"ck_{table}_{tag}_evidence_method",
        ),
        sa.CheckConstraint(
            f"{c('last_seen_at')} >= {c('first_seen_at')}", name=f"ck_{table}_{tag}_seen_order"
        ),
        sa.CheckConstraint(
            f"jsonb_typeof({c('carried')}) = 'object'", name=f"ck_{table}_{tag}_carried"
        ),
    ]
    for kind in ("first", "last", "last_complete"):
        items.append(
            sa.ForeignKeyConstraint(
                [c(f"{kind}_query_id"), "device_id"],
                ["snmp_queries.id", "snmp_queries.device_id"],
                name=f"fk_{table}_{tag}_{kind}_query",
            )
        )
    return items


def _interface_fk(table: str, column: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        [column, "device_id"],
        ["interfaces.id", "interfaces.device_id"],
        name=f"fk_{table}_{column}",
    )


def upgrade() -> None:
    op.create_index("ix_ip_mac_entries_mac_address", "ip_mac_entries", ["mac_address"])
    op.create_index("ix_ip_mac_entries_ip_address", "ip_mac_entries", ["ip_address"])

    op.create_table(
        "fdb_entries",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("fdb_id", sa.BigInteger(), nullable=True),
        sa.Column("mac_address", postgresql.MACADDR(), nullable=False),
        sa.Column("bridge_port", sa.Integer(), nullable=False),
        sa.Column("if_index", sa.Integer(), nullable=True),
        sa.Column("interface_id", sa.BigInteger(), nullable=True),
        sa.Column("port_failure", sa.String(CATEGORY), nullable=True),
        sa.Column("vlan_id", sa.SmallInteger(), nullable=True),
        sa.Column("vlan_failure", sa.String(CATEGORY), nullable=True),
        sa.Column("port_if_index", sa.Integer(), nullable=True),
        sa.Column("port_interface_id", sa.BigInteger(), nullable=True),
        sa.Column("stack_failure", sa.String(CATEGORY), nullable=True),
        *_group("fdb_entries", "entry", required=True),
        *_group("fdb_entries", "port_map"),
        *_group("fdb_entries", "vlan_map"),
        *_group("fdb_entries", "stack_map"),
        sa.PrimaryKeyConstraint("id", name="pk_fdb_entries"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], name="fk_fdb_entries_device_id"),
        sa.UniqueConstraint(
            "device_id",
            "fdb_id",
            "mac_address",
            "bridge_port",
            name="uq_fdb_entries_device_id_fdb_id_mac_address_bridge_port",
            postgresql_nulls_not_distinct=True,
        ),
        sa.CheckConstraint(
            "fdb_id IS NULL OR fdb_id BETWEEN 0 AND 4294967295", name="ck_fdb_entries_fdb_id"
        ),
        sa.CheckConstraint("bridge_port BETWEEN 0 AND 65535", name="ck_fdb_entries_bridge_port"),
        sa.CheckConstraint(
            f"if_index IS NULL OR if_index BETWEEN 1 AND {IF_INDEX_MAX}",
            name="ck_fdb_entries_if_index",
        ),
        sa.CheckConstraint(
            f"port_if_index IS NULL OR port_if_index BETWEEN 1 AND {IF_INDEX_MAX}",
            name="ck_fdb_entries_port_if_index",
        ),
        sa.CheckConstraint(
            "vlan_id IS NULL OR vlan_id BETWEEN 1 AND 4094", name="ck_fdb_entries_vlan_id"
        ),
        sa.CheckConstraint(_in("port_failure", PORT_FAILURES), name="ck_fdb_entries_port_failure"),
        sa.CheckConstraint(_in("vlan_failure", VLAN_FAILURES), name="ck_fdb_entries_vlan_failure"),
        sa.CheckConstraint(
            _in("stack_failure", STACK_FAILURES), name="ck_fdb_entries_stack_failure"
        ),
        sa.CheckConstraint(
            "port_failure IS NULL OR interface_id IS NULL",
            name="ck_fdb_entries_port_value_or_failure",
        ),
        sa.CheckConstraint(
            "vlan_failure IS NULL OR vlan_id IS NULL", name="ck_fdb_entries_vlan_value_or_failure"
        ),
        _interface_fk("fdb_entries", "interface_id"),
        _interface_fk("fdb_entries", "port_interface_id"),
    )
    op.create_index("ix_fdb_entries_mac_address", "fdb_entries", ["mac_address"])

    op.create_table(
        "fdb_attempts",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("run_id", sa.BigInteger(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("query_id", sa.BigInteger(), nullable=True),
        sa.Column("detail", sa.String(CATEGORY), nullable=True),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name="pk_fdb_attempts"),
        sa.ForeignKeyConstraint(["run_id"], ["collection_runs.id"], name="fk_fdb_attempts_run_id"),
        sa.ForeignKeyConstraint(["device_id"], ["devices.id"], name="fk_fdb_attempts_device_id"),
        sa.ForeignKeyConstraint(
            ["query_id", "device_id"],
            ["snmp_queries.id", "snmp_queries.device_id"],
            name="fk_fdb_attempts_query_device",
        ),
        sa.ForeignKeyConstraint(
            ["query_id", "run_id"],
            ["snmp_queries.id", "snmp_queries.run_id"],
            name="fk_fdb_attempts_query_run",
        ),
        sa.UniqueConstraint("run_id", "device_id", name="uq_fdb_attempts_run_id_device_id"),
        sa.CheckConstraint(_in("status", ATTEMPT_STATUSES), name="ck_fdb_attempts_status"),
        sa.CheckConstraint(
            "status NOT IN ('complete', 'partial', 'not_available') OR query_id IS NOT NULL",
            name="ck_fdb_attempts_query_required",
        ),
        # An error without a query (an isolated failure before the walk) says
        # why with a fixed code.
        sa.CheckConstraint(
            "status <> 'error' OR query_id IS NOT NULL OR detail IS NOT NULL",
            name="ck_fdb_attempts_error_detail",
        ),
        sa.CheckConstraint(
            "status NOT IN ('skipped', 'not_bridge') OR query_id IS NULL",
            name="ck_fdb_attempts_no_query",
        ),
        sa.CheckConstraint(
            "status <> 'skipped' OR detail IS NOT NULL", name="ck_fdb_attempts_skip_detail"
        ),
    )

    op.create_table(
        "aggregate_members",
        sa.Column("id", sa.BigInteger(), sa.Identity(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("aggregate_interface_id", sa.BigInteger(), nullable=False),
        sa.Column("member_if_index", sa.Integer(), nullable=False),
        sa.Column("member_interface_id", sa.BigInteger(), nullable=True),
        *_group("aggregate_members", "member", prefixed=False, required=True),
        sa.PrimaryKeyConstraint("id", name="pk_aggregate_members"),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name="fk_aggregate_members_device_id"
        ),
        sa.UniqueConstraint(
            "device_id",
            "aggregate_interface_id",
            "member_if_index",
            name="uq_aggregate_members_member",
        ),
        sa.CheckConstraint(
            f"member_if_index BETWEEN 1 AND {IF_INDEX_MAX}",
            name="ck_aggregate_members_member_if_index",
        ),
        _interface_fk("aggregate_members", "aggregate_interface_id"),
        _interface_fk("aggregate_members", "member_interface_id"),
    )


def downgrade() -> None:
    op.drop_table("aggregate_members")
    op.drop_table("fdb_attempts")
    op.drop_index("ix_fdb_entries_mac_address", table_name="fdb_entries")
    op.drop_table("fdb_entries")
    op.drop_index("ix_ip_mac_entries_ip_address", table_name="ip_mac_entries")
    op.drop_index("ix_ip_mac_entries_mac_address", table_name="ip_mac_entries")

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""sFlow traffic analysis: receptions, aggregates, counter samples, drops.

add-sflow-analysis (design D6): ``sflow_receptions`` (the source of sFlow
data, one row per agent of a device and interval), the interface and top
aggregates and the counter samples that reference it with ``(reception_id,
device_id)`` and are deleted with it, and ``sflow_drops`` (counts only).
Downgrade drops the five tables; no inventory table is changed.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-01
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None

TABLES = (
    "sflow_drops",
    "sflow_counter_samples",
    "traffic_top_aggregates",
    "traffic_interface_aggregates",
    "sflow_receptions",
)


def upgrade() -> None:
    op.create_table(
        "sflow_receptions",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("agent_address", postgresql.INET(), nullable=False),
        sa.Column("source_address", postgresql.INET(), nullable=True),
        sa.Column("interval_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
        sa.Column("datagrams", sa.BigInteger(), nullable=False),
        sa.Column("sequence_gaps", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "skipped",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("first_received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("key_limit", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.CheckConstraint(
            "datagrams >= 1 AND sequence_gaps >= 0", name=op.f("ck_sflow_receptions_counts")
        ),
        sa.CheckConstraint(
            "interval_seconds BETWEEN 60 AND 3600",
            name=op.f("ck_sflow_receptions_interval_seconds"),
        ),
        sa.CheckConstraint(
            "last_received_at >= first_received_at", name=op.f("ck_sflow_receptions_receive_order")
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name=op.f("fk_sflow_receptions_device_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sflow_receptions")),
        sa.UniqueConstraint(
            "device_id",
            "agent_address",
            "interval_start",
            name="uq_sflow_receptions_device_agent_interval",
        ),
        sa.UniqueConstraint("id", "device_id", name="uq_sflow_receptions_id_device_id"),
    )
    op.create_index(
        "ix_sflow_receptions_interval_start", "sflow_receptions", ["interval_start"], unique=False
    )
    op.create_table(
        "traffic_interface_aggregates",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("reception_id", sa.BigInteger(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("if_index", sa.Integer(), nullable=False),
        sa.Column("interface_id", sa.BigInteger(), nullable=True),
        sa.Column("in_bytes", sa.BigInteger(), nullable=False),
        sa.Column("in_frames", sa.BigInteger(), nullable=False),
        sa.Column("in_samples", sa.Integer(), nullable=False),
        sa.Column("in_variance", sa.Double(), nullable=False),
        sa.Column("out_bytes", sa.BigInteger(), nullable=False),
        sa.Column("out_frames", sa.BigInteger(), nullable=False),
        sa.Column("out_samples", sa.Integer(), nullable=False),
        sa.Column("out_variance", sa.Double(), nullable=False),
        sa.Column("min_rate", sa.BigInteger(), nullable=False),
        sa.Column("max_rate", sa.BigInteger(), nullable=False),
        sa.Column("drops", sa.BigInteger(), server_default=sa.text("0"), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.Column("method", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "method = 'sflow-sample-scaling'", name=op.f("ck_traffic_interface_aggregates_method")
        ),
        sa.CheckConstraint(
            "origin = 'inferred'", name=op.f("ck_traffic_interface_aggregates_always_inferred")
        ),
        sa.CheckConstraint(
            "if_index BETWEEN 1 AND 2147483647",
            name=op.f("ck_traffic_interface_aggregates_if_index"),
        ),
        sa.CheckConstraint(
            "in_bytes >= 0 AND in_frames >= 0 AND in_samples >= 0 AND in_variance >= 0",
            name=op.f("ck_traffic_interface_aggregates_in_values"),
        ),
        sa.CheckConstraint(
            "min_rate >= 1 AND max_rate >= min_rate AND drops >= 0",
            name=op.f("ck_traffic_interface_aggregates_rates"),
        ),
        sa.CheckConstraint(
            "out_bytes >= 0 AND out_frames >= 0 AND out_samples >= 0 AND out_variance >= 0",
            name=op.f("ck_traffic_interface_aggregates_out_values"),
        ),
        sa.ForeignKeyConstraint(
            ["interface_id", "device_id"],
            ["interfaces.id", "interfaces.device_id"],
            name="fk_traffic_interface_aggregates_interface_id",
        ),
        sa.ForeignKeyConstraint(
            ["reception_id", "device_id"],
            ["sflow_receptions.id", "sflow_receptions.device_id"],
            name="fk_traffic_interface_aggregates_reception",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_traffic_interface_aggregates")),
        sa.UniqueConstraint(
            "reception_id", "if_index", name="uq_traffic_interface_aggregates_reception_if_index"
        ),
    )
    op.create_table(
        "traffic_top_aggregates",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("reception_id", sa.BigInteger(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("dimension", sa.String(length=16), nullable=False),
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("bytes", sa.BigInteger(), nullable=False),
        sa.Column("frames", sa.BigInteger(), nullable=False),
        sa.Column("samples", sa.Integer(), nullable=False),
        sa.Column("variance", sa.Double(), nullable=False),
        sa.Column("min_rate", sa.BigInteger(), nullable=False),
        sa.Column("max_rate", sa.BigInteger(), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.Column("method", sa.String(length=64), nullable=False),
        sa.CheckConstraint(
            "dimension IN ('sender', 'receiver', 'protocol')",
            name=op.f("ck_traffic_top_aggregates_dimension"),
        ),
        sa.CheckConstraint(
            "method = 'sflow-sample-scaling'", name=op.f("ck_traffic_top_aggregates_method")
        ),
        sa.CheckConstraint(
            "origin = 'inferred'", name=op.f("ck_traffic_top_aggregates_always_inferred")
        ),
        sa.CheckConstraint(
            "bytes >= 0 AND frames >= 0 AND samples >= 0 AND variance >= 0",
            name=op.f("ck_traffic_top_aggregates_estimate_values"),
        ),
        sa.CheckConstraint(
            "min_rate >= 1 AND max_rate >= min_rate", name=op.f("ck_traffic_top_aggregates_rates")
        ),
        sa.ForeignKeyConstraint(
            ["reception_id", "device_id"],
            ["sflow_receptions.id", "sflow_receptions.device_id"],
            name="fk_traffic_top_aggregates_reception",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_traffic_top_aggregates")),
        sa.UniqueConstraint(
            "reception_id", "dimension", "key", name="uq_traffic_top_aggregates_reception_key"
        ),
    )
    op.create_table(
        "sflow_counter_samples",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("reception_id", sa.BigInteger(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("if_index", sa.Integer(), nullable=False),
        sa.Column("interface_id", sa.BigInteger(), nullable=True),
        sa.Column("received_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sequence", sa.BigInteger(), nullable=False),
        sa.Column("if_speed", sa.Numeric(precision=20, scale=0), nullable=False),
        sa.Column("in_octets", sa.Numeric(precision=20, scale=0), nullable=False),
        sa.Column("out_octets", sa.Numeric(precision=20, scale=0), nullable=False),
        sa.Column("in_errors", sa.BigInteger(), nullable=False),
        sa.Column("out_errors", sa.BigInteger(), nullable=False),
        sa.Column("in_discards", sa.BigInteger(), nullable=False),
        sa.Column("out_discards", sa.BigInteger(), nullable=False),
        sa.Column("if_status", sa.SmallInteger(), nullable=False),
        sa.Column("origin", sa.String(length=16), nullable=False),
        sa.CheckConstraint(
            "origin = 'observed'", name=op.f("ck_sflow_counter_samples_always_observed")
        ),
        sa.CheckConstraint(
            "if_index BETWEEN 1 AND 2147483647", name=op.f("ck_sflow_counter_samples_if_index")
        ),
        sa.CheckConstraint(
            "if_status BETWEEN 0 AND 3", name=op.f("ck_sflow_counter_samples_if_status")
        ),
        sa.CheckConstraint(
            "in_errors BETWEEN 0 AND 4294967295 AND out_errors BETWEEN 0 AND 4294967295 AND in_discards BETWEEN 0 AND 4294967295 AND out_discards BETWEEN 0 AND 4294967295",
            name=op.f("ck_sflow_counter_samples_events_range"),
        ),
        sa.CheckConstraint(
            "in_octets BETWEEN 0 AND 18446744073709551615 AND out_octets BETWEEN 0 AND 18446744073709551615 AND if_speed BETWEEN 0 AND 18446744073709551615",
            name=op.f("ck_sflow_counter_samples_octets_range"),
        ),
        sa.ForeignKeyConstraint(
            ["interface_id", "device_id"],
            ["interfaces.id", "interfaces.device_id"],
            name="fk_sflow_counter_samples_interface_id",
        ),
        sa.ForeignKeyConstraint(
            ["reception_id", "device_id"],
            ["sflow_receptions.id", "sflow_receptions.device_id"],
            name="fk_sflow_counter_samples_reception",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sflow_counter_samples")),
        sa.UniqueConstraint(
            "reception_id", "if_index", name="uq_sflow_counter_samples_reception_if_index"
        ),
    )
    op.create_index(
        "ix_sflow_counter_samples_device_if_index",
        "sflow_counter_samples",
        ["device_id", "if_index", "received_at"],
        unique=False,
    )
    op.create_table(
        "sflow_drops",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("interval_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("interval_seconds", sa.Integer(), nullable=False),
        sa.Column("reason", sa.String(length=32), nullable=False),
        sa.Column("protocol", sa.String(length=16), server_default=sa.text("''"), nullable=False),
        sa.Column("count", sa.BigInteger(), nullable=False),
        sa.CheckConstraint(
            "(reason = 'other_protocol' AND protocol IN ('sflow/4', 'sflow/2', 'netflow/5', 'netflow/9', 'ipfix/10', 'unknown')) OR (reason <> 'other_protocol' AND protocol = '')",
            name=op.f("ck_sflow_drops_protocol"),
        ),
        sa.CheckConstraint(
            "reason IN ('too_large', 'rate_limited', 'malformed', 'other_protocol', 'unknown_agent', 'ambiguous_agent', 'out_of_scope', 'store_unavailable')",
            name=op.f("ck_sflow_drops_reason"),
        ),
        sa.CheckConstraint("count >= 1", name=op.f("ck_sflow_drops_count")),
        sa.CheckConstraint(
            "interval_seconds BETWEEN 60 AND 3600", name=op.f("ck_sflow_drops_interval_seconds")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sflow_drops")),
        sa.UniqueConstraint(
            "interval_start", "reason", "protocol", name="uq_sflow_drops_interval_reason_protocol"
        ),
    )


def downgrade() -> None:
    for table in TABLES:
        op.drop_table(table)

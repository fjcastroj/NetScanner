# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Interface polling: selections, samples, agent restarts.

Migration Plan of add-interface-polling: ``monitored_interfaces`` (one row per
monitoring period, one active row per interface), the unique constraint
``(id, run_id)`` on ``snmp_queries``, ``interface_samples`` with the
composite foreign keys of design D5, ``agent_restarts`` (design D9) and the
partial unique index ``uq_collection_runs_one_active_polling``. Downgrade
drops the three tables, the constraint and the index; polling runs already
recorded stay as historical runs.

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-26
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None

C32 = 4294967295  # 2^32 - 1
C64 = 18446744073709551615  # 2^64 - 1


def _counter(column: str, maximum: int) -> str:
    return f"{column} IS NULL OR {column} BETWEEN 0 AND {maximum}"


def upgrade() -> None:
    op.create_unique_constraint(op.f("uq_snmp_queries_id_run_id"), "snmp_queries", ["id", "run_id"])
    op.create_index(
        "uq_collection_runs_one_active_polling",
        "collection_runs",
        [sa.text("(true)")],
        unique=True,
        postgresql_where=sa.text("status IN ('pending', 'running') AND kind = 'polling'"),
    )

    op.create_table(
        "monitored_interfaces",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("interface_id", sa.BigInteger(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("selected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("counter_width", sa.SmallInteger(), nullable=True),
        sa.CheckConstraint(
            "counter_width IN (32, 64)", name=op.f("ck_monitored_interfaces_counter_width")
        ),
        sa.CheckConstraint(
            "ended_at IS NULL OR ended_at >= selected_at",
            name=op.f("ck_monitored_interfaces_period"),
        ),
        sa.ForeignKeyConstraint(
            ["interface_id", "device_id"],
            ["interfaces.id", "interfaces.device_id"],
            name="fk_monitored_interfaces_interface_id",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_monitored_interfaces")),
        sa.UniqueConstraint(
            "id", "interface_id", name=op.f("uq_monitored_interfaces_id_interface_id")
        ),
    )
    op.create_index(
        "uq_monitored_interfaces_one_active",
        "monitored_interfaces",
        ["interface_id"],
        unique=True,
        postgresql_where=sa.text("ended_at IS NULL"),
    )

    counters = ("in_octets", "out_octets", "in_errors", "out_errors", "in_discards", "out_discards")
    values = (*counters, "oper_status", "discontinuity_time")
    op.create_table(
        "interface_samples",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("run_id", sa.BigInteger(), nullable=False),
        sa.Column("query_id", sa.BigInteger(), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("interface_id", sa.BigInteger(), nullable=False),
        sa.Column("selection_id", sa.BigInteger(), nullable=False),
        sa.Column("sampled_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("sys_uptime", sa.BigInteger(), nullable=True),
        sa.Column("counter_width", sa.SmallInteger(), nullable=False),
        sa.Column("in_octets", sa.Numeric(precision=20, scale=0), nullable=True),
        sa.Column("out_octets", sa.Numeric(precision=20, scale=0), nullable=True),
        sa.Column("in_errors", sa.BigInteger(), nullable=True),
        sa.Column("out_errors", sa.BigInteger(), nullable=True),
        sa.Column("in_discards", sa.BigInteger(), nullable=True),
        sa.Column("out_discards", sa.BigInteger(), nullable=True),
        sa.Column("oper_status", sa.SmallInteger(), nullable=True),
        sa.Column("discontinuity_time", sa.BigInteger(), nullable=True),
        sa.Column("speed_bps", sa.BigInteger(), nullable=True),
        sa.Column("if_type", sa.Integer(), nullable=True),
        sa.Column("speed_query_id", sa.BigInteger(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.CheckConstraint(
            "status IN ('ok', 'partial', 'not_available')",
            name=op.f("ck_interface_samples_status"),
        ),
        sa.CheckConstraint(
            "counter_width IN (32, 64)", name=op.f("ck_interface_samples_counter_width")
        ),
        sa.CheckConstraint(
            f"({_counter('in_octets', C64)}) AND ({_counter('out_octets', C64)})"
            f" AND (counter_width = 64 OR (({_counter('in_octets', C32)})"
            f" AND ({_counter('out_octets', C32)})))",
            name=op.f("ck_interface_samples_octets_range"),
        ),
        sa.CheckConstraint(
            " AND ".join(
                f"({_counter(c, C32)})"
                for c in ("in_errors", "out_errors", "in_discards", "out_discards")
            ),
            name=op.f("ck_interface_samples_events_range"),
        ),
        sa.CheckConstraint(
            f"({_counter('sys_uptime', C32)}) AND ({_counter('discontinuity_time', C32)})",
            name=op.f("ck_interface_samples_timeticks_range"),
        ),
        sa.CheckConstraint(
            "oper_status IS NULL OR oper_status BETWEEN 1 AND 7",
            name=op.f("ck_interface_samples_oper_status"),
        ),
        sa.CheckConstraint(
            "speed_bps IS NULL OR speed_bps >= 0", name=op.f("ck_interface_samples_speed")
        ),
        sa.CheckConstraint(
            f"status <> 'ok' OR num_nulls({', '.join(values)}) = 0",
            name=op.f("ck_interface_samples_ok_complete"),
        ),
        sa.CheckConstraint(
            f"status <> 'not_available' OR num_nonnulls({', '.join(counters)}) = 0",
            name=op.f("ck_interface_samples_not_available_empty"),
        ),
        sa.ForeignKeyConstraint(
            ["query_id", "device_id"],
            ["snmp_queries.id", "snmp_queries.device_id"],
            name="fk_interface_samples_query_device",
        ),
        sa.ForeignKeyConstraint(
            ["query_id", "run_id"],
            ["snmp_queries.id", "snmp_queries.run_id"],
            name="fk_interface_samples_query_run",
        ),
        sa.ForeignKeyConstraint(
            ["interface_id", "device_id"],
            ["interfaces.id", "interfaces.device_id"],
            name="fk_interface_samples_interface_id",
        ),
        sa.ForeignKeyConstraint(
            ["selection_id", "interface_id"],
            ["monitored_interfaces.id", "monitored_interfaces.interface_id"],
            name="fk_interface_samples_selection",
        ),
        sa.ForeignKeyConstraint(
            ["speed_query_id", "device_id"],
            ["snmp_queries.id", "snmp_queries.device_id"],
            name="fk_interface_samples_speed_query",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_interface_samples")),
    )
    op.create_index(
        "ix_interface_samples_interface_time", "interface_samples", ["interface_id", "sampled_at"]
    )

    op.create_table(
        "agent_restarts",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), nullable=False),
        sa.Column("device_id", sa.BigInteger(), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("run_id", sa.BigInteger(), nullable=False),
        sa.Column("query_id", sa.BigInteger(), nullable=False),
        sa.Column("interfaces", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("if_table_query_id", sa.BigInteger(), nullable=True),
        sa.Column("if_xtable_query_id", sa.BigInteger(), nullable=True),
        sa.Column("results", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.CheckConstraint(
            "(checked_at IS NULL) = (results IS NULL)",
            name=op.f("ck_agent_restarts_checked_with_results"),
        ),
        sa.CheckConstraint(
            "checked_at IS NULL OR (if_table_query_id IS NOT NULL AND checked_at >= detected_at)",
            name=op.f("ck_agent_restarts_check_sources"),
        ),
        sa.ForeignKeyConstraint(
            ["device_id"], ["devices.id"], name=op.f("fk_agent_restarts_device_id")
        ),
        sa.ForeignKeyConstraint(
            ["query_id", "device_id"],
            ["snmp_queries.id", "snmp_queries.device_id"],
            name="fk_agent_restarts_query_device",
        ),
        sa.ForeignKeyConstraint(
            ["query_id", "run_id"],
            ["snmp_queries.id", "snmp_queries.run_id"],
            name="fk_agent_restarts_query_run",
        ),
        sa.ForeignKeyConstraint(
            ["if_table_query_id", "device_id"],
            ["snmp_queries.id", "snmp_queries.device_id"],
            name="fk_agent_restarts_if_table_query",
        ),
        sa.ForeignKeyConstraint(
            ["if_xtable_query_id", "device_id"],
            ["snmp_queries.id", "snmp_queries.device_id"],
            name="fk_agent_restarts_if_xtable_query",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agent_restarts")),
    )


def downgrade() -> None:
    op.drop_table("agent_restarts")
    op.drop_index("ix_interface_samples_interface_time", table_name="interface_samples")
    op.drop_table("interface_samples")
    op.drop_index("uq_monitored_interfaces_one_active", table_name="monitored_interfaces")
    op.drop_table("monitored_interfaces")
    op.drop_index("uq_collection_runs_one_active_polling", table_name="collection_runs")
    op.drop_constraint(op.f("uq_snmp_queries_id_run_id"), "snmp_queries", type_="unique")

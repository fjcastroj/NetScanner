# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Flow receptions for sFlow and NetFlow v5 (add-netflow-v5-input, data model).

- ``sflow_receptions`` becomes ``flow_receptions``: ``agent_address`` becomes
  ``exporter_address``, with the protocol, the listen port, the device
  attribution (method, origin, evidence) and the NetFlow counts (flows, lost
  flows, out-of-order datagrams, exporter restarts, clock offset) and the sFlow
  ``assignment_mismatch``. Existing rows are sFlow, attributed by their agent
  address (observed), with no listen port.
- The aggregates gain the traffic interval (NULL: the reception's own), the
  basis (existing rows: ``sampled``), the counted flows and the apportioned
  flag, and one check of (basis, origin, method) replaces the fixed origin.
- ``sflow_drops`` becomes ``flow_drops``, with the listen port; the protocol
  allowed depends on the reason, and ``unknown_exporter`` is a reason.

Downgrade refuses while NetFlow data exists: it cannot be represented before
this revision and would be lost silently.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-02
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None

AGGREGATES = ("traffic_interface_aggregates", "traffic_top_aggregates")
SAMPLED = "sflow-sample-scaling"
VALUE_METHODS = (
    SAMPLED,
    "netflow-sample-scaling",
    "netflow-exporter-count",
    "netflow-uniform-apportioning",
)
OLD_REASONS = (
    "too_large",
    "rate_limited",
    "malformed",
    "other_protocol",
    "unknown_agent",
    "ambiguous_agent",
    "out_of_scope",
    "store_unavailable",
)
REASONS = (*OLD_REASONS[:6], "unknown_exporter", *OLD_REASONS[6:])
LABELS = ("sflow/4", "sflow/2", "netflow/5", "netflow/9", "ipfix/10", "unknown")
DROP_PROTOCOLS = {
    "other_protocol": LABELS,
    "unknown_agent": ("",),
    "ambiguous_agent": ("",),
    "unknown_exporter": ("netflow/5",),
    "out_of_scope": ("", "netflow/5"),
    "malformed": ("", "netflow/5"),
    "rate_limited": ("", "netflow/5"),
    "too_large": ("",),
    "store_unavailable": ("",),
}


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _rename_constraints(table: str, old: str, new: str, names: tuple[str, ...]) -> None:
    for name in names:
        op.execute(
            f"ALTER TABLE {table} RENAME CONSTRAINT {name.format(old)} TO {name.format(new)}"
        )


RECEPTION_CONSTRAINTS = (
    "pk_{}",
    "uq_{}_id_device_id",
    "fk_{}_device_id",
    "ck_{}_counts",
    "ck_{}_interval_seconds",
    "ck_{}_receive_order",
)
DROP_CONSTRAINTS = (
    "pk_{}",
    "ck_{}_reason",
    "ck_{}_protocol",
    "ck_{}_count",
    "ck_{}_interval_seconds",
)


def _counter(name: str) -> sa.Column:
    return sa.Column(name, sa.BigInteger(), server_default=sa.text("0"), nullable=False)


def upgrade() -> None:
    # --- receptions ------------------------------------------------------------
    op.rename_table("sflow_receptions", "flow_receptions")
    _rename_constraints("flow_receptions", "sflow_receptions", "flow_receptions",
                        RECEPTION_CONSTRAINTS)  # fmt: skip
    op.execute("ALTER INDEX ix_sflow_receptions_interval_start"
               " RENAME TO ix_flow_receptions_interval_start")  # fmt: skip
    op.alter_column("flow_receptions", "agent_address", new_column_name="exporter_address")
    defaults = {
        "protocol": ("sflow/5", 16),
        "attribution_method": ("sflow-agent-address", 32),
        "attribution_origin": ("observed", 16),
    }
    for name, (value, length) in defaults.items():
        op.add_column(
            "flow_receptions",
            sa.Column(
                name, sa.String(length), server_default=sa.text(f"'{value}'"), nullable=False
            ),
        )
        op.alter_column("flow_receptions", name, server_default=None)
    op.add_column("flow_receptions", sa.Column("listen_port", sa.Integer(), nullable=True))
    op.add_column(
        "flow_receptions",
        sa.Column(
            "attribution_evidence",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    for name in ("flows", "lost_flows", "out_of_order", "exporter_restarts"):
        op.add_column("flow_receptions", _counter(name))
    op.add_column("flow_receptions", sa.Column("clock_offset_ms", sa.BigInteger(), nullable=True))
    op.add_column("flow_receptions", _counter("assignment_mismatch"))
    op.drop_constraint(op.f("uq_sflow_receptions_device_agent_interval"), "flow_receptions")
    op.create_unique_constraint(
        "uq_flow_receptions_reception_key",
        "flow_receptions",
        ["device_id", "protocol", "exporter_address", "listen_port", "interval_start"],
        postgresql_nulls_not_distinct=True,
    )
    op.drop_constraint(op.f("ck_flow_receptions_counts"), "flow_receptions", type_="check")
    op.create_check_constraint(
        op.f("ck_flow_receptions_counts"),
        "flow_receptions",
        "datagrams >= 1 AND sequence_gaps >= 0 AND flows >= 0 AND lost_flows >= 0"
        " AND out_of_order >= 0 AND exporter_restarts >= 0 AND assignment_mismatch >= 0",
    )
    op.create_check_constraint(
        op.f("ck_flow_receptions_protocol"),
        "flow_receptions",
        "protocol IN ('sflow/5', 'netflow/5')",
    )
    op.create_check_constraint(
        op.f("ck_flow_receptions_attribution"),
        "flow_receptions",
        "(protocol = 'sflow/5' AND attribution_method = 'sflow-agent-address'"
        " AND attribution_origin = 'observed' AND listen_port IS NULL)"
        " OR (protocol = 'netflow/5'"
        " AND attribution_method IN ('netflow-port-assignment', 'netflow-source-address')"
        " AND attribution_origin = 'inferred' AND listen_port IS NOT NULL"
        " AND listen_port BETWEEN 1 AND 65535"
        " AND attribution_evidence <> '{}'::jsonb)",
    )
    op.create_check_constraint(
        op.f("ck_flow_receptions_protocol_counts"),
        "flow_receptions",
        "(protocol = 'netflow/5' AND sequence_gaps = 0 AND assignment_mismatch = 0)"
        " OR (protocol = 'sflow/5' AND flows = 0 AND lost_flows = 0 AND out_of_order = 0"
        " AND exporter_restarts = 0 AND clock_offset_ms IS NULL)",
    )

    # --- aggregates --------------------------------------------------------------
    for table in AGGREGATES:
        interface = table == "traffic_interface_aggregates"
        op.add_column(table, sa.Column("interval_start", sa.DateTime(timezone=True), nullable=True))
        op.add_column(
            table,
            sa.Column("basis", sa.String(16), server_default=sa.text("'sampled'"), nullable=False),
        )
        for name in ("in_flows", "out_flows") if interface else ("flows",):
            op.add_column(table, _counter(name))
        op.add_column(
            table,
            sa.Column("apportioned", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        )
        for name in ("always_inferred", "method", "rates"):
            op.drop_constraint(op.f(f"ck_{table}_{name}"), table, type_="check")
        for prefix in ("in_", "out_") if interface else ("",):
            name = f"ck_{table}_{prefix or 'estimate_'}values"
            op.drop_constraint(op.f(name), table, type_="check")
            op.create_check_constraint(
                op.f(name),
                table,
                f"{prefix}bytes >= 0 AND {prefix}frames >= 0 AND {prefix}samples >= 0"
                f" AND {prefix}variance >= 0 AND {prefix}flows >= 0",
            )
        op.create_check_constraint(
            op.f(f"ck_{table}_rates"),
            table,
            "((basis = 'sampled' AND min_rate >= 1 AND max_rate >= min_rate)"
            " OR (basis <> 'sampled' AND min_rate = 0 AND max_rate = 0))"
            + (" AND drops >= 0" if interface else ""),
        )
        op.create_check_constraint(
            op.f(f"ck_{table}_basis"), table, "basis IN ('sampled', 'counted', 'apportioned')"
        )
        op.create_check_constraint(op.f(f"ck_{table}_method"), table, _in("method", VALUE_METHODS))
        op.create_check_constraint(
            op.f(f"ck_{table}_provenance"),
            table,
            "(basis = 'sampled' AND origin = 'inferred'"
            " AND method IN ('sflow-sample-scaling', 'netflow-sample-scaling'))"
            " OR (basis = 'counted' AND origin = 'observed'"
            " AND method = 'netflow-exporter-count' AND NOT apportioned)"
            " OR (basis = 'apportioned' AND origin = 'inferred'"
            " AND method = 'netflow-uniform-apportioning')",
        )
    op.drop_constraint(
        op.f("uq_traffic_interface_aggregates_reception_if_index"), "traffic_interface_aggregates"
    )
    op.create_unique_constraint(
        "uq_traffic_interface_aggregates_reception_if_index",
        "traffic_interface_aggregates",
        ["reception_id", "interval_start", "basis", "if_index"],
        postgresql_nulls_not_distinct=True,
    )
    op.drop_constraint(op.f("uq_traffic_top_aggregates_reception_key"), "traffic_top_aggregates")
    op.create_unique_constraint(
        "uq_traffic_top_aggregates_reception_key",
        "traffic_top_aggregates",
        ["reception_id", "interval_start", "basis", "dimension", "key"],
        postgresql_nulls_not_distinct=True,
    )

    # --- drops -----------------------------------------------------------------------
    op.rename_table("sflow_drops", "flow_drops")
    _rename_constraints("flow_drops", "sflow_drops", "flow_drops", DROP_CONSTRAINTS)
    op.add_column("flow_drops", sa.Column("listen_port", sa.Integer(), nullable=True))
    op.drop_constraint(op.f("uq_sflow_drops_interval_reason_protocol"), "flow_drops")
    op.create_unique_constraint(
        "uq_flow_drops_interval_reason_protocol",
        "flow_drops",
        ["interval_start", "reason", "protocol", "listen_port"],
        postgresql_nulls_not_distinct=True,
    )
    op.drop_constraint(op.f("ck_flow_drops_reason"), "flow_drops", type_="check")
    op.create_check_constraint(op.f("ck_flow_drops_reason"), "flow_drops", _in("reason", REASONS))
    op.drop_constraint(op.f("ck_flow_drops_protocol"), "flow_drops", type_="check")
    op.create_check_constraint(
        op.f("ck_flow_drops_protocol"),
        "flow_drops",
        " OR ".join(
            f"(reason = '{reason}' AND {_in('protocol', protocols)})"
            for reason, protocols in DROP_PROTOCOLS.items()
        ),
    )
    op.create_check_constraint(
        op.f("ck_flow_drops_listen_port"),
        "flow_drops",
        "listen_port IS NULL OR (protocol = 'netflow/5' AND listen_port BETWEEN 1 AND 65535)",
    )


NETFLOW_DATA = (
    "SELECT (SELECT count(*) FROM flow_receptions WHERE protocol <> 'sflow/5')"
    " + (SELECT count(*) FROM flow_drops WHERE listen_port IS NOT NULL"
    "    OR reason = 'unknown_exporter' OR (reason <> 'other_protocol' AND protocol <> ''))"
    " + (SELECT count(*) FROM traffic_interface_aggregates"
    "    WHERE basis <> 'sampled' OR interval_start IS NOT NULL)"
    " + (SELECT count(*) FROM traffic_top_aggregates"
    "    WHERE basis <> 'sampled' OR interval_start IS NOT NULL)"
)


def downgrade() -> None:
    found = op.get_bind().execute(sa.text(NETFLOW_DATA)).scalar()
    if found:
        raise RuntimeError(
            "migration 0009 cannot be downgraded while NetFlow data exists"
            f" ({found} rows); delete it or wait for its retention first"
        )
    # --- drops -----------------------------------------------------------------------
    for name in ("listen_port", "protocol", "reason"):
        op.drop_constraint(op.f(f"ck_flow_drops_{name}"), "flow_drops", type_="check")
    op.drop_constraint(op.f("uq_flow_drops_interval_reason_protocol"), "flow_drops")
    op.drop_column("flow_drops", "listen_port")
    op.create_check_constraint(
        op.f("ck_flow_drops_reason"), "flow_drops", _in("reason", OLD_REASONS)
    )
    op.create_check_constraint(
        op.f("ck_flow_drops_protocol"),
        "flow_drops",
        f"(reason = 'other_protocol' AND {_in('protocol', LABELS)})"
        " OR (reason <> 'other_protocol' AND protocol = '')",
    )
    op.create_unique_constraint(
        "uq_sflow_drops_interval_reason_protocol",
        "flow_drops",
        ["interval_start", "reason", "protocol"],
    )
    _rename_constraints("flow_drops", "flow_drops", "sflow_drops", DROP_CONSTRAINTS)
    op.rename_table("flow_drops", "sflow_drops")

    # --- aggregates --------------------------------------------------------------
    op.drop_constraint(op.f("uq_traffic_top_aggregates_reception_key"), "traffic_top_aggregates")
    op.create_unique_constraint(
        "uq_traffic_top_aggregates_reception_key",
        "traffic_top_aggregates",
        ["reception_id", "dimension", "key"],
    )
    op.drop_constraint(
        op.f("uq_traffic_interface_aggregates_reception_if_index"), "traffic_interface_aggregates"
    )
    op.create_unique_constraint(
        "uq_traffic_interface_aggregates_reception_if_index",
        "traffic_interface_aggregates",
        ["reception_id", "if_index"],
    )
    for table in AGGREGATES:
        interface = table == "traffic_interface_aggregates"
        for name in ("provenance", "method", "basis", "rates"):
            op.drop_constraint(op.f(f"ck_{table}_{name}"), table, type_="check")
        for prefix in ("in_", "out_") if interface else ("",):
            name = f"ck_{table}_{prefix or 'estimate_'}values"
            op.drop_constraint(op.f(name), table, type_="check")
            op.create_check_constraint(
                op.f(name),
                table,
                f"{prefix}bytes >= 0 AND {prefix}frames >= 0 AND {prefix}samples >= 0"
                f" AND {prefix}variance >= 0",
            )
        for name in ("apportioned", "in_flows", "out_flows") if interface else (
            "apportioned", "flows"
        ):  # fmt: skip
            op.drop_column(table, name)
        op.drop_column(table, "basis")
        op.drop_column(table, "interval_start")
        op.create_check_constraint(
            op.f(f"ck_{table}_rates"),
            table,
            "min_rate >= 1 AND max_rate >= min_rate" + (" AND drops >= 0" if interface else ""),
        )
        op.create_check_constraint(op.f(f"ck_{table}_method"), table, f"method = '{SAMPLED}'")
        op.create_check_constraint(
            op.f(f"ck_{table}_always_inferred"), table, "origin = 'inferred'"
        )

    # --- receptions ------------------------------------------------------------
    for name in ("protocol_counts", "attribution", "protocol", "counts"):
        op.drop_constraint(op.f(f"ck_flow_receptions_{name}"), "flow_receptions", type_="check")
    op.drop_constraint(op.f("uq_flow_receptions_reception_key"), "flow_receptions")
    for name in (
        "assignment_mismatch",
        "clock_offset_ms",
        "exporter_restarts",
        "out_of_order",
        "lost_flows",
        "flows",
        "attribution_evidence",
        "listen_port",
        "attribution_origin",
        "attribution_method",
        "protocol",
    ):
        op.drop_column("flow_receptions", name)
    op.alter_column("flow_receptions", "exporter_address", new_column_name="agent_address")
    op.create_check_constraint(
        op.f("ck_flow_receptions_counts"),
        "flow_receptions",
        "datagrams >= 1 AND sequence_gaps >= 0",
    )
    op.create_unique_constraint(
        "uq_sflow_receptions_device_agent_interval",
        "flow_receptions",
        ["device_id", "agent_address", "interval_start"],
    )
    op.execute("ALTER INDEX ix_flow_receptions_interval_start"
               " RENAME TO ix_sflow_receptions_interval_start")  # fmt: skip
    _rename_constraints("flow_receptions", "flow_receptions", "sflow_receptions",
                        RECEPTION_CONSTRAINTS)  # fmt: skip
    op.rename_table("flow_receptions", "sflow_receptions")

# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Francisco Javier Castro Jiménez
# Developed as part of the Final Degree Project (TFE), Bachelor's Degree in
# Computer Engineering, Universidad Internacional de La Rioja (UNIR).
"""Remote system description of a neighbour entry.

add-device-neighbors (design D12): ``neighbor_entries.remote_sys_desc`` joins
the ``entry`` group. Discovery already walks ``lldpRemSysDesc`` with the rest
of ``lldpRemTable``; it is now stored, with no new query. An existing entry
was stored without it, so the field is recorded as never retrieved in the
group's carried fields: it reads as unknown, not as absent, until the next
``lldpRemTable`` query of that device. Downgrade drops the column and those
carried entries.

Revision ID: 0007
Revises: 0006
Create Date: 2026-11-30
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("neighbor_entries", sa.Column("remote_sys_desc", sa.String(length=1024)))
    op.execute(
        "UPDATE neighbor_entries"
        ' SET entry_carried = entry_carried || \'{"remote_sys_desc": {"retrieved": false}}\''
        " WHERE entry_origin IS NOT NULL"
    )


def downgrade() -> None:
    op.execute("UPDATE neighbor_entries SET entry_carried = entry_carried - 'remote_sys_desc'")
    op.drop_column("neighbor_entries", "remote_sys_desc")

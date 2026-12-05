"""agent provider mappings (per-agent LLM provider override)

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-05 10:00:00.000000
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "agent_provider_mappings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("agent_name", sa.String(length=64), nullable=False),
        sa.Column("provider_name", sa.String(length=64), nullable=False),
        sa.Column("tenant_id", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_agent_provider_mappings")),
        sa.UniqueConstraint("tenant_id", "agent_name", name=op.f("uq_agent_provider_mappings_tenant_id_agent_name")),
    )
    with op.batch_alter_table("agent_provider_mappings", schema=None) as batch_op:
        batch_op.create_index(batch_op.f("ix_agent_provider_mappings_tenant_id"), ["tenant_id"], unique=False)


def downgrade() -> None:
    with op.batch_alter_table("agent_provider_mappings", schema=None) as batch_op:
        batch_op.drop_index(batch_op.f("ix_agent_provider_mappings_tenant_id"))
    op.drop_table("agent_provider_mappings")

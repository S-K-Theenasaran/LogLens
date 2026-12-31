"""Add verified application ownership and isolate customer activity.

Revision ID: 5e3c2a7d9410
Revises: 31f5abc40410

Historical logs and activity windows are deliberately NOT assigned by name.
"""
from alembic import op
import sqlalchemy as sa

revision = "5e3c2a7d9410"
down_revision = "31f5abc40410"
branch_labels = None
depends_on = None


def upgrade():
    op.add_column("logs", sa.Column("registered_application_id", sa.Integer(), nullable=True))
    op.add_column("logs", sa.Column("owner_id", sa.Integer(), nullable=True))
    op.create_unique_constraint(
        "uq_registered_application_id_owner", "registered_applications", ["id", "owner_id"]
    )
    op.create_foreign_key(
        "fk_logs_registered_application_owner", "logs", "registered_applications",
        ["registered_application_id", "owner_id"], ["id", "owner_id"],
    )
    op.create_check_constraint(
        "ck_logs_verified_ownership", "logs",
        "(registered_application_id IS NULL AND owner_id IS NULL) OR "
        "(registered_application_id IS NOT NULL AND owner_id IS NOT NULL)",
    )
    op.create_foreign_key("fk_logs_owner", "logs", "users", ["owner_id"], ["id"])
    op.create_index("ix_logs_owner_received_at", "logs", ["owner_id", "received_at"])

    op.drop_constraint("registered_applications_name_key_key", "registered_applications", type_="unique")
    op.create_unique_constraint(
        "uq_registered_app_owner_name", "registered_applications", ["owner_id", "name_key"]
    )

    op.drop_constraint("uq_sample_error_message", "sample_errors", type_="unique")
    op.create_unique_constraint(
        "uq_sample_error_owner_message", "sample_errors",
        ["created_by", "application_key", "normalized_message"],
    )

    op.create_table(
        "tenant_activity_windows",
        sa.Column("owner_id", sa.Integer(), sa.ForeignKey("users.id"), primary_key=True),
        sa.Column("application", sa.String(255), primary_key=True),
        sa.Column("window_start", sa.Integer(), primary_key=True),
        *[sa.Column(name, sa.Integer(), nullable=False) for name in (
            "total_logs", "info_count", "warning_count", "error_count",
            "critical_count", "debug_count",
        )],
    )


def downgrade():
    # Older code broadcasts customer data. Refuse rollback until an operator
    # has explicitly planned and reviewed a safe database restoration.
    raise RuntimeError("Customer-isolation downgrade is disabled; restore a reviewed backup instead.")

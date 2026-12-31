from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    Boolean,
    ForeignKey,
    JSON,
    Index,
    UniqueConstraint,
    ForeignKeyConstraint,
    CheckConstraint,
)

from database.connection import Base


def utc_now():
    return datetime.now(timezone.utc).isoformat()


# ==================================================
# USERS
# ==================================================

class User(Base):

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)

    full_name = Column(String(150), nullable=False)

    email = Column(
        String(255),
        unique=True,
        nullable=False,
        index=True
    )

    password_hash = Column(String(255), nullable=False)

    is_active = Column(Boolean, default=True, nullable=False)

    created_at = Column(String(40), default=utc_now, nullable=False)


# ==================================================
# APPLICATION LOGS
# ==================================================

class Log(Base):

    __tablename__ = "logs"

    id = Column(String(128), primary_key=True)

    timestamp = Column(String(64), nullable=False)

    received_at = Column(
        String(40),
        default=utc_now,
        nullable=False
    )

    application = Column(String(255), nullable=False)
    # Verified at ingestion; NULL denotes unassigned legacy records.
    registered_application_id = Column(
        Integer, nullable=True
    )
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    level = Column(String(20), nullable=False)

    message = Column(Text, nullable=False)

    raw_log = Column(Text, nullable=False)

    is_error = Column(Boolean, nullable=False)

    severity = Column(String(20), nullable=True)

    detection_method = Column(String(50), nullable=True)

    __table_args__ = (
        Index(
            "ix_logs_application_received_at",
            "application",
            "received_at"
        ),
        Index("ix_logs_owner_received_at", "owner_id", "received_at"),
        ForeignKeyConstraint(
            ["registered_application_id", "owner_id"],
            ["registered_applications.id", "registered_applications.owner_id"],
            name="fk_logs_registered_application_owner",
        ),
        CheckConstraint(
            "(registered_application_id IS NULL AND owner_id IS NULL) OR "
            "(registered_application_id IS NOT NULL AND owner_id IS NOT NULL)",
            name="ck_logs_verified_ownership",
        ),
    )


# ==================================================
# ERROR INCIDENTS
# ==================================================

class Incident(Base):

    __tablename__ = "incidents"

    id = Column(String(150), primary_key=True)

    log_id = Column(
        String(128),
        ForeignKey("logs.id"),
        nullable=False,
        unique=True
    )

    title = Column(String(255), nullable=False)

    severity = Column(
        String(20),
        nullable=False,
        index=True
    )

    status = Column(
        String(30),
        default="investigating",
        nullable=False
    )

    created_at = Column(
        String(40),
        default=utc_now,
        nullable=False
    )

    updated_at = Column(
        String(40),
        default=utc_now,
        onupdate=utc_now,
        nullable=False
    )


# ==================================================
# AI INVESTIGATIONS
# ==================================================

class Investigation(Base):

    __tablename__ = "investigations"

    id = Column(Integer, primary_key=True)

    incident_id = Column(
        String(150),
        ForeignKey("incidents.id"),
        nullable=False,
        unique=True
    )

    model = Column(String(100), nullable=False)

    explanation = Column(Text, nullable=False)

    cause = Column(Text, nullable=False)

    impact = Column(Text, nullable=False)

    evidence = Column(Text, nullable=False)

    related_logs = Column(JSON, default=list, nullable=False)

    logs_to_check = Column(JSON, default=list, nullable=False)

    recommendations = Column(JSON, default=list, nullable=False)

    commands = Column(JSON, default=list, nullable=False)

    uncertainty = Column(Text, nullable=False)

    created_at = Column(
        String(40),
        default=utc_now,
        nullable=False
    )


# ==================================================
# USER NOTIFICATIONS
# ==================================================

class Notification(Base):

    __tablename__ = "notifications"

    id = Column(Integer, primary_key=True)

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    incident_id = Column(
        String(150),
        ForeignKey("incidents.id"),
        nullable=False,
        index=True
    )

    is_read = Column(
        Boolean,
        default=False,
        nullable=False
    )

    created_at = Column(
        String(40),
        default=utc_now,
        nullable=False
    )

    read_at = Column(String(40), nullable=True)

    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "incident_id",
            name="uq_user_incident_notification"
        ),
    )
    # ==================================================
# USER NOTIFICATION PREFERENCES
# ==================================================

class UserPreference(Base):

    __tablename__ = "user_preferences"

    user_id = Column(
        Integer,
        ForeignKey("users.id"),
        primary_key=True
    )

    critical_enabled = Column(
        Boolean,
        default=True,
        nullable=False
    )

    high_enabled = Column(
        Boolean,
        default=True,
        nullable=False
    )

    medium_enabled = Column(
        Boolean,
        default=True,
        nullable=False
    )

    low_enabled = Column(
        Boolean,
        default=True,
        nullable=False
    )

    updated_at = Column(
        String(40),
        default=utc_now,
        onupdate=utc_now,
        nullable=False
    )
    


# ==========================================
# PERSONALIZED SLACK PREFERENCES
# ==========================================

from sqlalchemy import CheckConstraint, true, false


class SlackPreference(Base):

    __tablename__ = "slack_preferences"

    __table_args__ = (
        UniqueConstraint(
            "slack_team_id",
            "slack_user_id",
            name="uq_slack_workspace_user",
        ),
        CheckConstraint(
            '''
            (
                slack_team_id IS NULL
                AND slack_user_id IS NULL
            )
            OR
            (
                slack_team_id IS NOT NULL
                AND slack_user_id IS NOT NULL
            )
            ''',
            name="ck_slack_account_link",
        ),
        CheckConstraint(
            '''
            NOT slack_enabled
            OR
            (
                slack_team_id IS NOT NULL
                AND slack_user_id IS NOT NULL
            )
            ''',
            name="ck_slack_enabled_requires_link",
        ),
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        primary_key=True,
    )

    slack_user_id = Column(
        String(100),
        nullable=True,
    )

    slack_team_id = Column(
        String(100),
        nullable=True,
    )

    slack_enabled = Column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )

    critical_enabled = Column(
        Boolean,
        default=True,
        server_default=true(),
        nullable=False,
    )

    high_enabled = Column(
        Boolean,
        default=True,
        server_default=true(),
        nullable=False,
    )

    medium_enabled = Column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )

    low_enabled = Column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )
    # ==========================================
# SLACK ACCOUNT VERIFICATION
# ==========================================

class SlackLinkChallenge(Base):

    __tablename__ = "slack_link_challenges"

    user_id = Column(
        Integer,
        ForeignKey(
            "users.id",
            ondelete="CASCADE",
        ),
        primary_key=True,
    )

    slack_user_id = Column(
        String(100),
        nullable=False,
    )

    slack_team_id = Column(
        String(100),
        nullable=False,
    )

    challenge_id = Column(
        String(64),
        nullable=False,
        unique=True,
    )

    code_digest = Column(
        String(64),
        nullable=False,
    )

    created_at = Column(
        Integer,
        nullable=False,
    )

    expires_at = Column(
        Integer,
        nullable=False,
    )

    attempts = Column(
        Integer,
        default=0,
        nullable=False,
    )

    delivered = Column(
        Boolean,
        default=False,
        server_default=false(),
        nullable=False,
    )
    # ==========================================
# SLACK VERIFICATION RATE LIMITING
# ==========================================

class SlackLinkRateLimit(Base):

    __tablename__ = "slack_link_rate_limits"

    key = Column(
        String(255),
        primary_key=True,
    )

    window_started_at = Column(
        Integer,
        nullable=False,
    )

    last_requested_at = Column(
        Integer,
        nullable=False,
    )

    request_count = Column(
        Integer,
        nullable=False,
        default=0,
    )
# ==========================================
# PERSISTENT SLACK DELIVERY QUEUE
# ==========================================

class SlackDelivery(Base):

    __tablename__ = "slack_deliveries"

    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "incident_id",
            name="uq_slack_user_incident",
        ),
    )

    id = Column(
        Integer,
        primary_key=True,
        autoincrement=True,
    )

    user_id = Column(
        Integer,
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    incident_id = Column(
        String(150),
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )

    slack_user_id = Column(
        String(100),
        nullable=False,
    )

    slack_team_id = Column(
        String(100),
        nullable=False,
    )

    severity = Column(
        String(20),
        nullable=False,
    )

    status = Column(
        String(20),
        default="pending",
        nullable=False,
        index=True,
    )

    attempts = Column(
        Integer,
        default=0,
        nullable=False,
    )

    created_at = Column(
        Integer,
        nullable=False,
    )

    next_attempt_at = Column(
        Integer,
        nullable=False,
        index=True,
    )

    lease_token = Column(
        String(64),
        nullable=True,
    )

    lease_until = Column(
        Integer,
        nullable=True,
    )

    sent_at = Column(
        Integer,
        nullable=True,
    )

    slack_message_ts = Column(
        String(100),
        nullable=True,
    )

    last_error = Column(
        String(500),
        nullable=True,
    )


# ==================================================
# LOCAL AI REFERENCE EXAMPLES
# ==================================================

class SampleError(Base):

    __tablename__ = "sample_errors"

    id = Column(Integer, primary_key=True)

    title = Column(String(150), nullable=False)

    application = Column(String(255), nullable=False)

    application_key = Column(String(255), nullable=False)

    message = Column(Text, nullable=False)

    normalized_message = Column(Text, nullable=False)

    severity = Column(String(20), nullable=False)

    note = Column(Text, default="", nullable=False)

    source = Column(String(20), nullable=False)

    source_filename = Column(String(255), nullable=True)

    created_by = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False
    )

    created_at = Column(
        String(40),
        default=utc_now,
        nullable=False
    )

    __table_args__ = (
        UniqueConstraint(
            "created_by",
            "application_key",
            "normalized_message",
            name="uq_sample_error_owner_message"
        ),
        CheckConstraint(
            "severity IN ('Low', 'Medium', 'High', 'Critical')",
            name="ck_sample_error_severity"
        ),
    )


# REGISTERED APPLICATIONS

class RegisteredApplication(Base):

    __tablename__ = "registered_applications"

    id = Column(Integer, primary_key=True)

    name = Column(String(150), nullable=False)

    name_key = Column(
        String(255), nullable=False
    )
    __table_args__ = (
        UniqueConstraint("owner_id", "name_key", name="uq_registered_app_owner_name"),
        UniqueConstraint("id", "owner_id", name="uq_registered_application_id_owner"),
    )
    owner_id = Column(
        Integer,
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    key_digest = Column(
        String(64), unique=True, nullable=True
    )

    key_prefix = Column(String(16), nullable=True)

    created_at = Column(
        String(40), default=utc_now, nullable=False
    )

    rotated_at = Column(String(40), nullable=True)

    revoked_at = Column(String(40), nullable=True)

    last_accepted_at = Column(String(40), nullable=True)

# Statistical activity windows

from sqlalchemy import Table

ACTIVITY_WINDOWS = Table(
    "activity_windows",
    Base.metadata,

    Column("application", String(255), primary_key=True),
    Column("window_start", Integer, primary_key=True),

    Column("total_logs", Integer, nullable=False),
    Column("info_count", Integer, nullable=False),
    Column("warning_count", Integer, nullable=False),
    Column("error_count", Integer, nullable=False),
    Column("critical_count", Integer, nullable=False),
    Column("debug_count", Integer, nullable=False)
)


# Customer-scoped statistical windows. Keep the original table for historical
# records with ambiguous provenance; never use it for customer monitoring.
TENANT_ACTIVITY_WINDOWS = Table(
    "tenant_activity_windows",
    Base.metadata,
    Column("owner_id", Integer, ForeignKey("users.id"), primary_key=True),
    Column("application", String(255), primary_key=True),
    Column("window_start", Integer, primary_key=True),
    Column("total_logs", Integer, nullable=False),
    Column("info_count", Integer, nullable=False),
    Column("warning_count", Integer, nullable=False),
    Column("error_count", Integer, nullable=False),
    Column("critical_count", Integer, nullable=False),
    Column("debug_count", Integer, nullable=False),
)

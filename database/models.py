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
    UniqueConstraint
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
    
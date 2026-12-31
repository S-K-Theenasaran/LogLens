import time

from sqlalchemy import select, or_, update
from sqlalchemy.dialects.postgresql import insert

from database.connection import SessionLocal

from database.models import (
    User,
    Log,
    Incident,
    Investigation,
    Notification,
    UserPreference,
    SlackPreference,
    SlackDelivery,
    RegisteredApplication,
)


# ==========================================
# SAVE INCOMING LOG AND INCIDENT
# ==========================================

def resolve_log_owner(application_id, application_name):
    if application_id is None:
        # Trusted internal legacy messages are stored without customer access.
        return None
    with SessionLocal() as db:
        row = db.get(RegisteredApplication, application_id)
        if row is None or row.name != application_name:
            raise ValueError("Invalid registered application identity")
        return row.owner_id


def save_log(log, incident=None):

    with SessionLocal.begin() as db:

        owner_id = log.get("ownerId")

        inserted_id = db.execute(
            insert(Log)
            .values(
                id=log["id"],
                timestamp=log["timestamp"],
                received_at=log["receivedAt"],
                application=log["application"],
                registered_application_id=log.get("registeredApplicationId"),
                owner_id=owner_id,
                level=log["level"],
                message=log["message"],
                raw_log=log["rawLog"],
                is_error=log["isError"],
                severity=log.get("severity"),
                detection_method=log.get("detectionMethod"),
            )
            .on_conflict_do_nothing(index_elements=[Log.id])
            .returning(Log.id)
        ).scalar_one_or_none()

        if inserted_id is None:
            return False

        # Normal logs do not require notifications.

        if incident is None:
            return True


        # Prevent duplicate incident creation.

        existing_incident = db.get(
            Incident,
            incident["id"]
        )

        if existing_incident is not None:
            return False


        # Save the detected incident.

        db.add(
            Incident(
                id=incident["id"],
                log_id=log["id"],
                title=incident["title"],
                severity=incident["severity"],
                status="investigating" if owner_id is not None else "failed",
            )
        )

        db.flush()

        if owner_id is None:
            return True

        severity = str(
            incident["severity"]
        ).strip().lower()


        # ==================================
        # LOGLENS DASHBOARD NOTIFICATIONS
        # ==================================

        create_dashboard_notifications(
            db,
            incident["id"],
            severity,
            owner_id,
        )


        # ==================================
        # PERSONALIZED SLACK NOTIFICATIONS
        # ==================================

        queue_slack_notifications(
            db,
            incident["id"],
            severity,
            owner_id,
        )
        return True


# ==========================================
# CREATE DASHBOARD NOTIFICATIONS
# ==========================================

def create_dashboard_notifications(
    db,
    incident_id,
    severity,
    owner_id,
):

    severity_columns = {

        "critical":
            UserPreference.critical_enabled,

        "high":
            UserPreference.high_enabled,

        "medium":
            UserPreference.medium_enabled,

        "low":
            UserPreference.low_enabled,

    }


    preference_column = severity_columns.get(
        severity
    )

    if preference_column is None:
        return


    user_ids = db.scalars(

        select(User.id)

        .outerjoin(
            UserPreference,
            UserPreference.user_id == User.id,
        )

        .where(

            User.id == owner_id,
            User.is_active.is_(True),
            or_(

                UserPreference.user_id.is_(None),

                preference_column.is_(True),

            ),

        )

    ).all()


    for user_id in user_ids:

        db.add(

            Notification(

                user_id=user_id,

                incident_id=incident_id,

                is_read=False,

            )

        )


# ==========================================
# QUEUE PERSONALIZED SLACK NOTIFICATIONS
# ==========================================

def queue_slack_notifications(
    db,
    incident_id,
    severity,
    owner_id,
):

    # Slack preferences are completely
    # independent of dashboard preferences.

    severity_columns = {

        "critical":
            SlackPreference.critical_enabled,

        "high":
            SlackPreference.high_enabled,

        "medium":
            SlackPreference.medium_enabled,

        "low":
            SlackPreference.low_enabled,

    }


    preference_column = severity_columns.get(
        severity
    )

    if preference_column is None:
        return


    # Only active users with verified Slack
    # accounts and matching preferences qualify.

    recipients = db.execute(

        select(

            SlackPreference.user_id,

            SlackPreference.slack_user_id,

            SlackPreference.slack_team_id,

        )

        .join(

            User,

            User.id == SlackPreference.user_id,

        )

        .where(

            User.id == owner_id,
            User.is_active.is_(True),
            SlackPreference.slack_enabled.is_(True),

            SlackPreference.slack_user_id.is_not(None),

            SlackPreference.slack_team_id.is_not(None),

            preference_column.is_(True),

        )

    ).all()


    now = int(time.time())


    for recipient in recipients:

        db.add(

            SlackDelivery(

                user_id=recipient.user_id,

                incident_id=incident_id,

                slack_user_id=recipient.slack_user_id,

                slack_team_id=recipient.slack_team_id,

                severity=severity,

                status="pending",

                attempts=0,

                created_at=now,

                next_attempt_at=now,

            )

        )


# ==========================================
# SAVE AI INVESTIGATION REPORT
# ==========================================

def save_investigation(
    incident_id,
    report,
    model,
):

    with SessionLocal.begin() as db:

        incident = db.get(
            Incident,
            incident_id,
        )

        if incident is None:

            raise ValueError(
                "Incident not found"
            )


        investigation = db.scalar(

            select(Investigation)

            .where(

                Investigation.incident_id
                == incident_id

            )

        )


        if investigation is None:

            investigation = Investigation(

                incident_id=incident_id

            )

            db.add(investigation)


        investigation.model = model

        investigation.explanation = (
            report["explanation"]
        )

        investigation.cause = (
            report["cause"]
        )

        investigation.impact = (
            report["impact"]
        )

        investigation.evidence = (
            report["evidence"]
        )

        investigation.related_logs = (
            report["relatedLogs"]
        )

        investigation.logs_to_check = (
            report["logsToCheck"]
        )

        investigation.recommendations = (
            report["recommendations"]
        )

        investigation.commands = (
            report["commands"]
        )

        investigation.uncertainty = (
            report["uncertainty"]
        )


        incident.status = "completed"


# ==========================================
# MARK INVESTIGATION AS FAILED
# ==========================================

def mark_investigation_failed(
    incident_id
):

    with SessionLocal.begin() as db:

        incident = db.get(
            Incident,
            incident_id,
        )

        if incident is not None:

            if incident.status != "completed":

                incident.status = "failed"


# ==========================================
# RECOVER INTERRUPTED INVESTIGATIONS
# ==========================================

def recover_interrupted_investigations():

    with SessionLocal.begin() as db:

        result = db.execute(

            update(Incident)

            .where(

                Incident.status == "investigating"

            )

            .values(

                status="failed"

            )

        )

        return result.rowcount
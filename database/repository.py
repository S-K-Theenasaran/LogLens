from sqlalchemy import select, or_, update

from database.connection import SessionLocal

from database.models import (
    User,
    Log,
    Incident,
    Investigation,
    Notification,
    UserPreference
)


def save_log(log, incident=None):

    with SessionLocal.begin() as db:

        existing_log = db.get(Log, log["id"])

        if existing_log is None:

            db.add(
                Log(
                    id=log["id"],
                    timestamp=log["timestamp"],
                    received_at=log["receivedAt"],
                    application=log["application"],
                    level=log["level"],
                    message=log["message"],
                    raw_log=log["rawLog"],
                    is_error=log["isError"],
                    severity=log.get("severity"),
                    detection_method=log.get(
                        "detectionMethod"
                    )
                )
            )

            db.flush()

        if incident is None:
            return

        existing_incident = db.get(
            Incident,
            incident["id"]
        )

        if existing_incident is not None:
            return

        db.add(
            Incident(
                id=incident["id"],
                log_id=log["id"],
                title=incident["title"],
                severity=incident["severity"],
                status="investigating"
            )
        )

        db.flush()

        # Create notifications according to
        # each user's saved severity preferences.

        severity = str(
            incident["severity"]
        ).strip().lower()

        severity_columns = {
            "critical": UserPreference.critical_enabled,
            "high": UserPreference.high_enabled,
            "medium": UserPreference.medium_enabled,
            "low": UserPreference.low_enabled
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
                UserPreference.user_id == User.id
            )

            .where(

                User.is_active.is_(True),

                or_(
                    UserPreference.user_id.is_(None),
                    preference_column.is_(True)
                )

            )

        ).all()

        for user_id in user_ids:

            db.add(
                Notification(
                    user_id=user_id,
                    incident_id=incident["id"],
                    is_read=False
                )
            )


def save_investigation(incident_id, report, model):

    with SessionLocal.begin() as db:

        incident = db.get(
            Incident,
            incident_id
        )

        if incident is None:
            raise ValueError("Incident not found")

        investigation = db.scalar(
            select(Investigation).where(
                Investigation.incident_id == incident_id
            )
        )

        if investigation is None:

            investigation = Investigation(
                incident_id=incident_id
            )

            db.add(investigation)

        investigation.model = model

        investigation.explanation = report["explanation"]

        investigation.cause = report["cause"]

        investigation.impact = report["impact"]

        investigation.evidence = report["evidence"]

        investigation.related_logs = report["relatedLogs"]

        investigation.logs_to_check = report["logsToCheck"]

        investigation.recommendations = report["recommendations"]

        investigation.commands = report["commands"]

        investigation.uncertainty = report["uncertainty"]

        incident.status = "completed"


def mark_investigation_failed(incident_id):

    with SessionLocal.begin() as db:

        incident = db.get(
            Incident,
            incident_id
        )

        if incident is not None:

            if incident.status != "completed":

                incident.status = "failed"


def recover_interrupted_investigations():

    with SessionLocal.begin() as db:

        result = db.execute(
            update(Incident)
            .where(Incident.status == "investigating")
            .values(status="failed")
        )

        return result.rowcount
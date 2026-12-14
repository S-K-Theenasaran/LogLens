from app.local_ai import ERROR_EXAMPLES,ERROR_PATTERNS
from math import ceil
from datetime import datetime, timezone
import re
from fastapi import APIRouter, Depends, Query, HTTPException

from sqlalchemy import select, func, case
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Log, Incident, Investigation
from app.user_routes import get_current_user

router = APIRouter(
    prefix="/api",
    tags=["History"],
    dependencies=[Depends(get_current_user)]
)

# ==========================================
# SEVERITY FILTERING
# ==========================================

VALID_SEVERITIES = {
    "critical",
    "high",
    "medium",
    "low"
}


def selected_severities(severity):

    if severity is None:
        return None

    levels = {
        value.strip().lower()
        for value in severity.split(",")
        if value.strip()
    }

    invalid_levels = levels - VALID_SEVERITIES

    if invalid_levels:

        raise HTTPException(
            status_code=400,
            detail=(
                "Invalid severity levels: "
                + ", ".join(sorted(invalid_levels))
            )
        )

    return sorted(levels)


def filter_logs(condition, severity):

    levels = selected_severities(severity)

    if levels is not None:

        condition = condition & (

            Log.is_error.is_(False)

            |

            (
                Log.is_error.is_(True)
                &
                func.lower(
                    func.trim(Log.severity)
                ).in_(levels)
            )

        )

    return condition


def filter_incidents(condition, severity):

    levels = selected_severities(severity)

    if levels is not None:

        condition = condition & (

            func.lower(
                func.trim(Incident.severity)
            ).in_(levels)

        )

    return condition


# ==========================================
# SERIALIZATION
# ==========================================

def serialize_log(log):

    return {
        "id": log.id,
        "timestamp": log.timestamp,
        "receivedAt": log.received_at,
        "application": log.application,
        "level": log.level,
        "message": log.message,
        "rawLog": log.raw_log,
        "isError": log.is_error,
        "severity": log.severity,
        "detectionMethod": log.detection_method
    }


def serialize_report(report):

    if report is None:
        return None

    return {
        "explanation": report.explanation,
        "cause": report.cause,
        "impact": report.impact,
        "evidence": report.evidence,
        "relatedLogs": report.related_logs,
        "logsToCheck": report.logs_to_check,
        "recommendations": report.recommendations,
        "commands": report.commands,
        "uncertainty": report.uncertainty
    }


def serialize_incident(incident, log, report):

    return {
        "id": incident.id,
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "createdAt": incident.created_at,
        "log": serialize_log(log),
        "report": serialize_report(report)
    }


# ==========================================
# PAGINATION RESPONSE
# ==========================================

def paginated_response(
    items,
    page,
    page_size,
    total,
    snapshot
):

    return {
        "items": items,
        "page": page,
        "pageSize": page_size,
        "total": total,
        "totalPages": ceil(total / page_size),
        "snapshot": snapshot
    }


# ==========================================
# PAGINATED APPLICATION LOGS
# ==========================================

@router.get("/logs")
def get_logs(

    page: int = Query(1, ge=1),

    page_size: int = Query(50, ge=1, le=100),

    snapshot: str | None = Query(None),

    severity: str | None = Query(None),

    db: Session = Depends(get_db)

):

    snapshot = snapshot or datetime.now(
        timezone.utc
    ).isoformat()

    condition = filter_logs(
        Log.received_at <= snapshot,
        severity
    )

    total = db.scalar(
        select(func.count())
        .select_from(Log)
        .where(condition)
    )

    logs = db.scalars(

        select(Log)

        .where(condition)

        .order_by(
            Log.received_at.desc(),
            Log.id.desc()
        )

        .offset((page - 1) * page_size)

        .limit(page_size)

    ).all()

    return paginated_response(
        [serialize_log(log) for log in logs],
        page,
        page_size,
        total,
        snapshot
    )


# ==========================================
# RETRIEVE A SPECIFIC LOG
# ==========================================

@router.get("/logs/{log_id}")
def get_log(

    log_id: str,

    db: Session = Depends(get_db)

):

    log = db.get(Log, log_id)

    if log is None:

        raise HTTPException(
            status_code=404,
            detail="Log not found"
        )

    # Preserve access to investigation evidence.
    return serialize_log(log)


# ==========================================
# PAGINATED INCIDENTS AND ALERTS
# ==========================================

@router.get("/incidents")
@router.get("/alerts")
def get_incidents(

    page: int = Query(1, ge=1),

    page_size: int = Query(10, ge=1, le=100),

    snapshot: str | None = Query(None),

    severity: str | None = Query(None),

    db: Session = Depends(get_db)

):

    snapshot = snapshot or datetime.now(
        timezone.utc
    ).isoformat()

    condition = filter_incidents(
        Incident.created_at <= snapshot,
        severity
    )

    total = db.scalar(

        select(func.count())

        .select_from(Incident)

        .where(condition)

    )

    rows = db.execute(

        select(
            Incident,
            Log,
            Investigation
        )

        .join(
            Log,
            Incident.log_id == Log.id
        )

        .outerjoin(
            Investigation,
            Investigation.incident_id == Incident.id
        )

        .where(condition)

        .order_by(
            Incident.created_at.desc(),
            Incident.id.desc()
        )

        .offset((page - 1) * page_size)

        .limit(page_size)

    ).all()

    items = [

        serialize_incident(
            incident,
            log,
            report
        )

        for incident, log, report in rows

    ]

    return paginated_response(
        items,
        page,
        page_size,
        total,
        snapshot
    )


# ==========================================
# DASHBOARD STATISTICS
# ==========================================

@router.get("/dashboard/summary")
def get_dashboard_summary(

    severity: str | None = Query(None),

    db: Session = Depends(get_db)

):

    log_condition = filter_logs(
        Log.id.is_not(None),
        severity
    )

    incident_condition = filter_incidents(
        Incident.id.is_not(None),
        severity
    )

    log_stats = db.execute(

        select(

            func.count(Log.id),

            func.count(
                case(
                    (Log.is_error.is_(False), 1)
                )
            )

        ).where(log_condition)

    ).one()

    incident_stats = db.execute(

        select(

            func.count(Incident.id),

            func.count(
                case(
                    (Incident.status == "completed", 1)
                )
            )

        ).where(incident_condition)

    ).one()

    return {

        "totalLogs": log_stats[0],

        "normalLogs": log_stats[1],

        "detectedErrors": incident_stats[0],

        "completedInvestigations": incident_stats[1]

    }


# ==========================================
# AGGREGATED ERROR PATTERNS
# ==========================================

@router.get("/dashboard/patterns")
def get_error_patterns(

    page: int = Query(1, ge=1),

    page_size: int = Query(20, ge=1, le=100),

    snapshot: str | None = Query(None),

    severity: str | None = Query(None),

    db: Session = Depends(get_db)

):

    snapshot = snapshot or datetime.now(
        timezone.utc
    ).isoformat()

    condition = filter_incidents(
        Incident.created_at <= snapshot,
        severity
    )

    grouped = (

        select(

            Incident.title.label("title"),

            Log.application.label("application"),

            func.count(
                Incident.id
            ).label("occurrences"),

            func.max(
                Incident.created_at
            ).label("last_seen")

        )

        .join(
            Log,
            Incident.log_id == Log.id
        )

        .where(condition)

        .group_by(
            Incident.title,
            Log.application
        )

        .subquery()

    )

    statistics = db.execute(

        select(

            func.count(),

            func.count(
                case(
                    (grouped.c.occurrences > 1, 1)
                )
            ),

            func.coalesce(
                func.sum(grouped.c.occurrences),
                0
            )

        ).select_from(grouped)

    ).one()

    rows = db.execute(

        select(grouped)

        .order_by(
            grouped.c.occurrences.desc(),
            grouped.c.last_seen.desc(),
            grouped.c.application,
            grouped.c.title
        )

        .offset((page - 1) * page_size)

        .limit(page_size)

    ).all()

    items = [

        {

            "title": row.title,

            "application": row.application,

            "count": row.occurrences,

            "lastSeen": row.last_seen

        }

        for row in rows

    ]

    return {

        **paginated_response(
            items,
            page,
            page_size,
            statistics[0],
            snapshot
        ),

        "uniquePatterns": statistics[0],

        "recurringPatterns": statistics[1],

        "totalErrors": statistics[2]

    }
# ==========================================
# LOCAL AI ERROR REFERENCE LIBRARY
# ==========================================

@router.get("/sample-errors")
def get_sample_errors():

    samples = []

    for index, message in enumerate(
        ERROR_EXAMPLES,
        start=1
    ):

        title = message
        category = "ML training example"
        severity = "Not assigned"

        for pattern, rule_severity, rule_title in ERROR_PATTERNS:

            if re.search(
                pattern,
                message,
                re.IGNORECASE
            ):

                title = rule_title
                category = "Pattern and ML"
                severity = rule_severity

                break

        samples.append({

            "id": index,

            "title": title,

            "category": category,

            "message": message,

            "severity": severity

        })

    return {

        "total": len(samples),

        "items": samples

    }
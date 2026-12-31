from database.connection import epoch_seconds, epoch_bucket
from app.activity_monitor import get_activity_snapshot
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
from app.customer_scope import owned_logs, owned_incidents

from app.sample_learning import (
    ReferenceBatch,
    can_edit_references,
    list_references,
    save_references
)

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

    db: Session = Depends(get_db),
    user = Depends(get_current_user),

):

    snapshot = snapshot or datetime.now(
        timezone.utc
    ).isoformat()

    condition = filter_logs(
        (Log.received_at <= snapshot) & owned_logs(user.id),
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

    db: Session = Depends(get_db),
    user = Depends(get_current_user),

):

    log = db.scalar(select(Log).where(Log.id == log_id, owned_logs(user.id)))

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

    db: Session = Depends(get_db),
    user = Depends(get_current_user),

):

    snapshot = snapshot or datetime.now(
        timezone.utc
    ).isoformat()

    condition = filter_incidents(
        (Incident.created_at <= snapshot) & owned_incidents(user.id),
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

    db: Session = Depends(get_db),
    user = Depends(get_current_user),

):

    log_condition = filter_logs(
        owned_logs(user.id),
        severity
    )

    incident_condition = filter_incidents(
        owned_incidents(user.id),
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

    db: Session = Depends(get_db),
    user = Depends(get_current_user),

):

    snapshot = snapshot or datetime.now(
        timezone.utc
    ).isoformat()

    condition = filter_incidents(
        (Incident.created_at <= snapshot) & owned_incidents(user.id),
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
            grouped.c.last_seen.desc(),
            grouped.c.occurrences.desc(),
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
def get_sample_errors(
    application: str | None = None,
    db: Session = Depends(get_db),
    user = Depends(get_current_user)
):

    from app.sample_learning import list_reference_services

    samples = []

    for index, message in enumerate(
        ERROR_EXAMPLES if application is None else [],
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

    samples = list_references(db, user, application) + samples

    return {
        "applications": list_reference_services(db, user),
        "canEdit": can_edit_references(user),
        "learningMode": "reference_matching",
        "total": len(samples),

        "items": samples

    }


@router.post("/sample-errors")
def add_sample_errors(
    batch: ReferenceBatch,
    db: Session = Depends(get_db),
    user = Depends(get_current_user)
):
    return save_references(batch, user, db)



@router.delete("/sample-errors/{reference_id}")
def remove_sample_error(
    reference_id: int,
    db: Session = Depends(get_db),
    user = Depends(get_current_user)
):

    from app.sample_learning import delete_reference

    return delete_reference(
        reference_id,
        user,
        db
    )



from app.sample_analysis import (
    FileAnalysisRequest,
    analyse_file
)


@router.post("/sample-errors/analyze")
def analyse_sample_file(
    request: FileAnalysisRequest,
    user = Depends(get_current_user)
):

    from app.sample_learning import can_edit_references

    if not can_edit_references(user):

        raise HTTPException(
            status_code=403,
            detail="Reference editing is restricted."
        )

    return analyse_file(request, owner_id=user.id)


# ==================================================
# ALERTS DASHBOARD - TIME BASED MONITORING
# ==================================================

from sqlalchemy import Integer, cast, and_


ALERT_SENSITIVITY = {
    "sensitive": 1,
    "balanced": 2,
    "conservative": 3,
}

ALERT_SEVERITY = {
    0: "None",
    1: "Low",
    2: "Medium",
    3: "High",
    4: "Critical",
}


@router.get("/dashboard/alert-activity")
def get_alert_activity(
    interval: int = Query(5),
    application: str | None = Query(None),
    sensitivity: str = Query("balanced"),
    severity: str | None = Query(None),
    db: Session = Depends(get_db),
    user = Depends(get_current_user),
):

    if interval not in (1, 5, 15):
        raise HTTPException(
            status_code=400,
            detail="Interval must be 1, 5 or 15 minutes.",
        )

    if sensitivity not in ALERT_SENSITIVITY:
        raise HTTPException(
            status_code=400,
            detail="Invalid alert sensitivity.",
        )

    now = datetime.now(timezone.utc)

    step = interval * 60

    current_bucket = (
        int(now.timestamp()) // step
    ) * step

    first_bucket = current_bucket - 14400

    window_start = datetime.fromtimestamp(
        now.timestamp() - 14400,
        tz=timezone.utc,
    ).isoformat()

    window_end = now.isoformat()

    minimum_rank = ALERT_SENSITIVITY[sensitivity]

    # Group logs according to arrival time.
    epoch = epoch_seconds(Log.received_at)

    bucket = epoch_bucket(epoch, step)

    severity_rank = case(
        {
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4,
        },
        value=func.lower(
            func.trim(Incident.severity)
        ),
        else_=0,
    )

    log_condition = and_(
        owned_logs(user.id),
        Log.received_at >= window_start,
        Log.received_at <= window_end,
    )

    if application:
        log_condition = and_(
            log_condition,
            Log.application == application,
        )

    incident_condition = filter_incidents(
        owned_incidents(user.id),
        severity,
    )

    periods = {}

    for timestamp in range(
        first_bucket,
        current_bucket + step,
        step,
    ):
        periods[timestamp] = {
            "start": datetime.fromtimestamp(
                timestamp, tz=timezone.utc
            ).isoformat(),
            "end": datetime.fromtimestamp(
                timestamp + step, tz=timezone.utc
            ).isoformat(),
            "logsChecked": 0,
            "errorsDetected": 0,
            "completedInvestigations": 0,
            "severity": "None",
            "severityRank": 0,
            "issueLevel": None,
            "flagged": False,
            "issues": [],
            "representativeIncidentId": None,
        }

    # Count every log, including normal activity.
    log_rows = db.execute(
        select(
            bucket.label("bucket"),
            func.count(Log.id).label("total"),
        )
        .where(log_condition)
        .group_by(bucket)
    ).all()

    for row in log_rows:
        period = periods.get(row.bucket)

        if period is not None:
            period["logsChecked"] = row.total
            period["issueLevel"] = 0

    # Aggregate actual detected incidents.
    incident_rows = db.execute(
        select(
            bucket.label("bucket"),
            func.count(Incident.id).label("total"),
            func.max(severity_rank).label("rank"),
            func.count(
                case(
                    (Incident.status == "completed", 1)
                )
            ).label("completed"),
        )
        .select_from(Incident)
        .join(Log, Incident.log_id == Log.id)
        .where(
            log_condition,
            incident_condition,
        )
        .group_by(bucket)
    ).all()

    for row in incident_rows:

        period = periods.get(row.bucket)

        if period is None:
            continue

        rank = int(row.rank or 0)

        period["errorsDetected"] = row.total
        period["completedInvestigations"] = row.completed

        period["severity"] = ALERT_SEVERITY[rank]
        period["severityRank"] = rank

        # Normalized severity scale, not error percentage.
        period["issueLevel"] = rank * 25

        period["flagged"] = rank >= minimum_rank

    # Group related issues inside each time period.
    grouped = (
        select(
            bucket.label("bucket"),
            Incident.title.label("title"),
            Log.application.label("application"),
            severity_rank.label("rank"),
            func.count(
                Incident.id
            ).label("occurrences"),
            func.sum(
                case(
                    (
                        Log.detection_method ==
                        "learned_reference",
                        1,
                    ),
                    else_=0,
                )
            ).label("sample_matches"),
        )
        .select_from(Incident)
        .join(Log, Incident.log_id == Log.id)
        .where(
            log_condition,
            incident_condition,
        )
        .group_by(
            bucket,
            Incident.title,
            Log.application,
            severity_rank,
        )
        .subquery()
    )

    ranked_issues = (
        select(
            grouped,
            func.row_number().over(
                partition_by=grouped.c.bucket,
                order_by=(
                    grouped.c.rank.desc(),
                    grouped.c.occurrences.desc(),
                    grouped.c.application,
                    grouped.c.title,
                ),
            ).label("position"),
        ).subquery()
    )

    issue_rows = db.execute(
        select(ranked_issues)
        .where(ranked_issues.c.position <= 5)
        .order_by(
            ranked_issues.c.bucket,
            ranked_issues.c.position,
        )
    ).all()

    for row in issue_rows:

        period = periods.get(row.bucket)

        if period is not None:
            period["issues"].append({
                "title": row.title,
                "application": row.application,
                "severity": ALERT_SEVERITY[row.rank],
                "occurrences": row.occurrences,
                "matchesSample": bool(
                    row.sample_matches
                ),
            })

    # Choose the most severe recent incident
    # as the representative summary for each period.
    ranked_incidents = (
        select(
            bucket.label("bucket"),
            Incident.id.label("incident_id"),
            func.row_number().over(
                partition_by=bucket,
                order_by=(
                    severity_rank.desc(),
                    Incident.created_at.desc(),
                    Incident.id.desc(),
                ),
            ).label("position"),
        )
        .select_from(Incident)
        .join(Log, Incident.log_id == Log.id)
        .where(
            log_condition,
            incident_condition,
        )
        .subquery()
    )

    representative_rows = db.execute(
        select(ranked_incidents)
        .where(ranked_incidents.c.position == 1)
    ).all()

    for row in representative_rows:

        period = periods.get(row.bucket)

        if period is not None:
            period["representativeIncidentId"] = (
                row.incident_id
            )

    # Determine the most affected application.
    affected_app = db.execute(
        select(
            Log.application,
            func.count(
                Incident.id
            ).label("total"),
        )
        .select_from(Incident)
        .join(Log, Incident.log_id == Log.id)
        .where(
            log_condition,
            incident_condition,
        )
        .group_by(Log.application)
        .order_by(
            func.count(Incident.id).desc(),
            Log.application,
        )
        .limit(1)
    ).first()

    applications = db.scalars(
        select(Log.application)
        .where(owned_logs(user.id))
        .distinct()
        .order_by(Log.application)
    ).all()

    # Retrieve the latest eligible incident,
    # regardless of history pagination.
    latest_query = (
        select(Incident, Log, Investigation)
        .select_from(Incident)
        .join(Log, Incident.log_id == Log.id)
        .outerjoin(
            Investigation,
            Investigation.incident_id == Incident.id,
        )
        .where(incident_condition)
    )

    if application:
        latest_query = latest_query.where(
            Log.application == application
        )

    latest_row = db.execute(
        latest_query
        .order_by(
            Incident.created_at.desc(),
            Incident.id.desc(),
        )
        .limit(1)
    ).first()

    latest_incident = (
        serialize_incident(*latest_row)
        if latest_row is not None
        else None
    )

    items = list(periods.values())

    return {
        "windowStart": window_start,
        "windowEnd": window_end,
        "interval": interval,
        "sensitivity": sensitivity,
        "alertThreshold": minimum_rank * 25,
        "applications": applications,
        "unusualPeriods": sum(
            period["flagged"] for period in items
        ),
        "totalLogsChecked": sum(
            period["logsChecked"] for period in items
        ),
        "totalErrors": sum(
            period["errorsDetected"] for period in items
        ),
        "aiSummariesReady": sum(
            period["completedInvestigations"]
            for period in items
        ),
        "mostAffectedApp": (
            {
                "application": affected_app.application,
                "errors": affected_app.total,
            }
            if affected_app is not None
            else None
        ),
        "latestIncident": latest_incident,
        "periods": items,
    }


# ==================================================
# RETRIEVE FULL INCIDENT BY ID
# ==================================================

@router.get("/incidents/{incident_id}")
def get_incident_detail(
    incident_id: str,
    db: Session = Depends(get_db),
    user = Depends(get_current_user),
):

    row = db.execute(
        select(Incident, Log, Investigation)
        .select_from(Incident)
        .join(
            Log,
            Incident.log_id == Log.id,
        )
        .outerjoin(
            Investigation,
            Investigation.incident_id == Incident.id,
        )
        .where(Incident.id == incident_id, owned_logs(user.id))
    ).first()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Incident not found.",
        )

    return serialize_incident(*row)



# ==================================================
# LIVE ACTIVITY DASHBOARD
# ==================================================

from datetime import timedelta
from database.models import SampleError


@router.get("/dashboard/live-activity")
def get_live_activity(
    application: str | None = Query(None),
    severity: str | None = Query(None),
    db: Session = Depends(get_db),
    user = Depends(get_current_user),
):

    now = datetime.now(timezone.utc)

    now_text = now.isoformat()

    hour_ago = (
        now - timedelta(hours=1)
    ).isoformat()

    minute_ago = (
        now - timedelta(minutes=1)
    ).isoformat()

    five_minutes_ago = (
        now - timedelta(minutes=5)
    ).isoformat()

    condition = (
        owned_logs(user.id)
        &
        (Log.received_at >= hour_ago)
        &
        (Log.received_at <= now_text)
    )

    if application:
        condition = condition & (
            Log.application == application
        )

    # ==========================================
    # ACCURATE ONE-HOUR STATISTICS
    # ==========================================

    stats = db.execute(
        select(
            func.count(Log.id).label("total"),

            func.count(
                case(
                    (Log.is_error.is_(False), 1)
                )
            ).label("normal"),

            func.count(
                case(
                    (Log.is_error.is_(True), 1)
                )
            ).label("errors"),

            func.count(
                case(
                    (
                        Log.detection_method ==
                        "learned_reference",
                        1
                    )
                )
            ).label("matches"),
        )
        .where(condition)
    ).one()

    normal_percentage = (
        round(stats.normal / stats.total * 100, 1)
        if stats.total
        else None
    )

    completed = db.scalar(
        select(func.count(Incident.id))
        .join(Log, Incident.log_id == Log.id)
        .where(
            condition,
            Incident.status == "completed"
        )
    )

    saved_references = db.scalar(
        select(func.count(SampleError.id)).where(SampleError.created_by == user.id)
    )

    # ==========================================
    # PER-APPLICATION MONITORING
    # ==========================================

    severity_rank = case(
        {
            "low": 1,
            "medium": 2,
            "high": 3,
            "critical": 4
        },
        value=func.lower(
            func.trim(Log.severity)
        ),
        else_=0
    )

    app_rows = db.execute(
        select(
            Log.application.label("application"),

            func.max(
                Log.received_at
            ).label("last_seen"),

            func.count(
                case(
                    (
                        Log.received_at >= minute_ago,
                        1
                    )
                )
            ).label("logs_per_minute"),

            func.count(
                case(
                    (
                        (Log.received_at >= five_minutes_ago)
                        &
                        Log.is_error.is_(True),
                        1
                    )
                )
            ).label("recent_errors"),

            func.max(
                case(
                    (
                        (Log.received_at >= five_minutes_ago)
                        &
                        Log.is_error.is_(True),
                        severity_rank
                    ),
                    else_=0
                )
            ).label("rank"),
        )
        .where(condition)
        .group_by(Log.application)
        .order_by(
            func.max(Log.received_at).desc()
        )
    ).all()

    apps = []

    for row in app_rows:

        rank = int(row.rank or 0)

        if rank == 4:
            status = "Critical error"
            color = "critical"

        elif rank == 3:
            status = "High severity"
            color = "high"

        elif rank == 2:
            status = "Needs attention"
            color = "medium"

        elif row.recent_errors > 0:
            status = "Errors observed"
            color = "low"

        elif row.logs_per_minute > 0:
            status = "No recent errors"
            color = "online"

        else:
            status = "No recent logs"
            color = "neutral"

        apps.append({
            "application": row.application,
            "lastSeen": row.last_seen,
            "logsPerMinute": row.logs_per_minute,
            "recentErrors": row.recent_errors,
            "severityRank": rank,
            "status": status,
            "color": color,
            "active": row.logs_per_minute > 0,
        })

    # ==========================================
    # RECENT UNUSUAL LOGS - NEWEST FIRST
    # ==========================================

    unusual_rows = db.execute(
        select(Incident, Log)
        .join(Log, Incident.log_id == Log.id)
        .where(
            condition,
            filter_incidents(
                Incident.id.is_not(None),
                severity
            )
        )
        .order_by(
            Log.received_at.desc(),
            Log.id.desc()
        )
        .limit(10)
    ).all()

    unusual_logs = [
        {
            "incidentId": incident.id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "application": log.application,
            "message": log.message,
            "timestamp": log.timestamp,
            "receivedAt": log.received_at,
            "matchesSample": (
                log.detection_method ==
                "learned_reference"
            ),
        }
        for incident, log in unusual_rows
    ]

    # Retain original recent activity table.
    recent_logs = db.scalars(
        select(Log)
        .where(
            filter_logs(condition, severity)
        )
        .order_by(
            Log.received_at.desc(),
            Log.id.desc()
        )
        .limit(20)
    ).all()

    available_apps = db.scalars(
        select(Log.application)
        .where(owned_logs(user.id))
        .distinct()
        .order_by(Log.application)
    ).all()

    return {
        "activityAnomalies": get_activity_snapshot(application, user_id=user.id),
        "windowStart": hour_ago,
        "windowEnd": now_text,
        "logsChecked": stats.total,
        "normalLogs": stats.normal,
        "normalPercentage": normal_percentage,
        "issuesSpotted": stats.errors,
        "completedInvestigations": completed or 0,
        "sampleMatches": stats.matches,
        "savedReferences": saved_references or 0,
        "activeApplications": sum(
            app["active"] for app in apps
        ),
        "applications": available_apps,
        "applicationActivity": apps,
        "unusualLogs": unusual_logs,
        "recentLogs": [
            serialize_log(log)
            for log in recent_logs
        ],
    }

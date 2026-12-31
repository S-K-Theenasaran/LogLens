from database.connection import epoch_seconds, epoch_bucket
import asyncio
import logging

from datetime import datetime, timezone

from sqlalchemy import (
    Table, Column, MetaData, String, Integer,
    select, case, func, cast, delete
)

from sqlalchemy.dialects.postgresql import insert

from database.connection import SessionLocal, engine
from database.models import Log, TENANT_ACTIVITY_WINDOWS as WINDOWS

from app.activity_anomaly import (
    analyse_application,
    MAX_WINDOWS,
)


logger = logging.getLogger("loglens.activity")

STEP = 300

RETENTION_SECONDS = 14 * 86400

COUNTS = (
    "total_logs",
    "info_count",
    "warning_count",
    "error_count",
    "critical_count",
    "debug_count",
)




snapshot = {
    "status": "starting",
    "intervalMinutes": 5,
    "sensitivity": "balanced",
    "results": [],
}


def iso_time(value):

    return datetime.fromtimestamp(
        value,
        timezone.utc
    ).isoformat()


def read_completed_windows(db, start, end):

    epoch = epoch_seconds(Log.received_at)

    bucket = epoch_bucket(epoch, STEP)

    level = func.upper(func.trim(Log.level))

    query = select(
        Log.owner_id.label("owner_id"),
        Log.application.label("application"),

        bucket.label("window_start"),

        func.count(Log.id).label("total_logs"),

        func.count(
            case((level == "INFO", 1))
        ).label("info_count"),

        func.count(
            case((level.in_(["WARN", "WARNING"]), 1))
        ).label("warning_count"),

        func.count(
            case((Log.is_error.is_(True), 1))
        ).label("error_count"),

        func.count(
            case((
                Log.is_error.is_(True)
                & (func.lower(Log.severity) == "critical"),
                1
            ))
        ).label("critical_count"),

        func.count(
            case((level == "DEBUG", 1))
        ).label("debug_count"),

    ).where(

        Log.owner_id.is_not(None),
        Log.received_at >= iso_time(start),

        Log.received_at < iso_time(end),

        epoch.is_not(None),

        bucket >= start,

        bucket < end,

    ).group_by(
        Log.owner_id,
        Log.application,
        bucket
    )

    return [
        dict(row)
        for row in db.execute(query).mappings()
    ]


def store_windows(db, rows):

    if not rows:
        return

    statement = insert(WINDOWS)

    statement = statement.on_conflict_do_update(
        index_elements=[
            "owner_id",
            "application",
            "window_start"
        ],
        set_={
            name: statement.excluded[name]
            for name in COUNTS
        }
    )

    db.execute(statement, rows)


def model_input(row):

    return {
        "application": row["application"],
        "start": row["window_start"],
        "totalLogs": row["total_logs"],
        "infoCount": row["info_count"],
        "warningCount": row["warning_count"],
        "errorCount": row["error_count"],
        "criticalCount": row["critical_count"],
        "debugCount": row["debug_count"],
    }


def refresh_activity(start, end):

    # Aggregate only completed windows.

    with SessionLocal() as db:

        rows = read_completed_windows(
            db, start, end
        )

    # Preserve aggregate statistics separately
    # from raw log retention.

    with SessionLocal.begin() as db:

        store_windows(db, rows)

        db.execute(
            delete(WINDOWS).where(
                WINDOWS.c.window_start
                < end - RETENTION_SECONDS
            )
        )

    # Load the latest completed window and
    # the preceding application-specific baseline.

    datasets = []

    with SessionLocal() as db:

        current_rows = db.execute(
            select(WINDOWS).where(
                WINDOWS.c.window_start == end - STEP
            )
        ).mappings().all()

        for current in current_rows:

            history = db.execute(
                select(WINDOWS).where(

                    WINDOWS.c.owner_id == current["owner_id"],
                    WINDOWS.c.application
                    == current["application"],

                    WINDOWS.c.window_start
                    < current["window_start"],

                ).order_by(
                    WINDOWS.c.window_start.desc()
                ).limit(MAX_WINDOWS)
            ).mappings().all()

            datasets.append((
                [model_input(row) for row in history],
                model_input(current),
                current["owner_id"],
            ))

    # Perform ML calculations outside database sessions.

    results = [
        {**analyse_application(history, current), "ownerId": owner_id}
        for history, current, owner_id in datasets
    ]

    return {
        "status": "monitoring",
        "intervalMinutes": 5,
        "sensitivity": "balanced",
        "windowStart": end - STEP,
        "windowEnd": end,
        "updatedAt": datetime.now(timezone.utc).isoformat(),
        "results": results,
    }


def get_activity_snapshot(application=None, *, user_id):

    if user_id is None:
        raise ValueError("Customer identity is required")
    result = snapshot.copy()
    result["results"] = [
        {key: value for key, value in item.items() if key != "ownerId"}
        for item in result["results"]
        if item.get("ownerId") == user_id
        and (not application or item["application"] == application)
    ]

    return result


async def monitor_activity():

    global snapshot

    last_boundary = None
    initialized = False

    while True:

        try:

            if not initialized:


                initialized = True

                logger.info(
                    "Statistical activity monitoring initialized"
                )

            now = datetime.now(timezone.utc)

            # Allow a short ingestion grace period
            # before evaluating a completed window.

            boundary = (
                (int(now.timestamp()) - 20)
                // STEP
            ) * STEP

            day_start = int(
                now.replace(
                    hour=0,
                    minute=0,
                    second=0,
                    microsecond=0
                ).timestamp()
            )

            if boundary != last_boundary:

                if last_boundary is None:

                    start = min(day_start, boundary)

                    if start < day_start:
                        await asyncio.sleep(15)
                        continue

                elif boundary - last_boundary == STEP:

                    start = last_boundary

                    if start >= day_start:
                        start = max(
                            day_start,
                            start - STEP
                        )

                else:

                    start = max(
                        day_start,
                        last_boundary
                    )

                snapshot = await asyncio.to_thread(
                    refresh_activity,
                    start,
                    boundary
                )

                last_boundary = boundary

                logger.info(
                    "Activity window analysed | Applications: %s | Anomalies: %s",
                    len(snapshot["results"]),
                    sum(
                        item["isAnomaly"] is True
                        for item in snapshot["results"]
                    )
                )

        except asyncio.CancelledError:

            raise

        except Exception:

            logger.exception(
                "Statistical activity monitoring failed"
            )

            snapshot = {
                "status": "unavailable",
                "intervalMinutes": 5,
                "sensitivity": "balanced",
                "results": [],
            }

        await asyncio.sleep(15)

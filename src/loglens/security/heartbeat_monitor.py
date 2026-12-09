import sqlite3

from contextlib import closing

import pandas as pd

from loglens.storage.database import DB_PATH

from loglens.security.storage import (
    initialize_security_database,
)


HEARTBEAT_TIMEOUT = 45


# ==========================================
# INITIALIZE HEARTBEAT MONITOR
# ==========================================

def initialize_heartbeat_monitor():

    initialize_security_database()

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        with connection:

            connection.execute("""
                CREATE TABLE IF NOT EXISTS backend_status (
                    service TEXT PRIMARY KEY,
                    last_heartbeat TEXT NOT NULL,
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS backend_outage_history (

                    id INTEGER PRIMARY KEY AUTOINCREMENT,

                    service TEXT NOT NULL,

                    outage_event_id INTEGER UNIQUE,

                    detected_at TEXT NOT NULL,

                    last_heartbeat TEXT NOT NULL,

                    recovered_at TEXT,

                    recovery_heartbeat TEXT,

                    duration_seconds REAL,

                    status TEXT NOT NULL DEFAULT 'ACTIVE',

                    reason TEXT NOT NULL,

                    root_cause_confirmed INTEGER NOT NULL
                        DEFAULT 0
                )
            """)

            connection.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS
                    idx_active_backend_outage

                ON backend_outage_history(service)

                WHERE status = 'ACTIVE'
            """)

            connection.execute("""
                CREATE INDEX IF NOT EXISTS
                    idx_backend_outage_history

                ON backend_outage_history(
                    detected_at DESC
                )
            """)


# ==========================================
# TIMESTAMP UTILITIES
# ==========================================

def normalize_timestamp(value):

    return pd.to_datetime(
        value,
        utc=True,
        errors="coerce"
    )


def format_timestamp(value):

    return value.strftime(
        "%Y-%m-%d %H:%M:%S"
    )


# ==========================================
# RECORD BACKEND OUTAGE
# ==========================================

def record_backend_outage(
    connection,
    service,
    last_heartbeat,
    now_text
):

    existing = connection.execute("""
        SELECT id

        FROM backend_outage_history

        WHERE service = ?

          AND status = 'ACTIVE'
    """, (service,)).fetchone()

    if existing:

        return False

    # Preserve the existing security notification flow.

    cursor = connection.execute("""
        INSERT INTO security_events (

            timestamp,
            component,
            source_ip,
            event_type,
            severity,
            description,
            failed_attempts
        )

        VALUES (?, ?, ?, ?, ?, ?, ?)

    """, (

        now_text,

        service,

        "",

        "BACKEND_UNREACHABLE",

        "HIGH",

        "Backend heartbeat missing",

        0
    ))

    event_id = cursor.lastrowid

    connection.execute("""
        INSERT INTO backend_outage_history (

            service,

            outage_event_id,

            detected_at,

            last_heartbeat,

            status,

            reason
        )

        VALUES (?, ?, ?, ?, 'ACTIVE', ?)

    """, (

        service,

        event_id,

        now_text,

        last_heartbeat,

        "Expected backend heartbeat was not received."
    ))

    return True


# ==========================================
# RECORD BACKEND RECOVERY
# ==========================================

def record_backend_recovery(
    connection,
    service,
    recovery_heartbeat,
    now
):

    outage = connection.execute("""
        SELECT id, detected_at

        FROM backend_outage_history

        WHERE service = ?

          AND status = 'ACTIVE'

    """, (service,)).fetchone()

    if outage is None:

        return False

    detected_at = normalize_timestamp(
        outage[1]
    )

    duration = None

    if not pd.isna(detected_at):

        duration = max(
            0,
            (now - detected_at).total_seconds()
        )

    connection.execute("""
        UPDATE backend_outage_history

        SET status = 'RECOVERED',

            recovered_at = ?,

            recovery_heartbeat = ?,

            duration_seconds = ?

        WHERE id = ?

    """, (

        format_timestamp(now),

        recovery_heartbeat,

        duration,

        outage[0]
    ))

    return True


# ==========================================
# CHECK BACKEND HEARTBEATS
# ==========================================

def check_backend_heartbeats():

    now = pd.Timestamp.now(tz="UTC")

    now_text = format_timestamp(now)

    statistics = {
        "online": 0,
        "unreachable": 0,
        "new_outages": 0,
        "recoveries": 0,
        "invalid_heartbeats": 0
    }

    notifications = []

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        with connection:

            connection.execute("BEGIN IMMEDIATE")

            heartbeats = connection.execute("""
                SELECT component, MAX(timestamp)

                FROM live_log_entries

                WHERE message = 'Backend heartbeat'

                GROUP BY component

            """).fetchall()

            for service, last_heartbeat in heartbeats:

                last_seen = normalize_timestamp(
                    last_heartbeat
                )

                if pd.isna(last_seen):

                    statistics[
                        "invalid_heartbeats"
                    ] += 1

                    continue

                age = (
                    now - last_seen
                ).total_seconds()

                if age < 0:

                    statistics[
                        "invalid_heartbeats"
                    ] += 1

                    continue

                heartbeat_text = format_timestamp(
                    last_seen
                )

                status = (

                    "ONLINE"

                    if age <= HEARTBEAT_TIMEOUT

                    else "UNREACHABLE"
                )

                previous = connection.execute("""
                    SELECT status

                    FROM backend_status

                    WHERE service = ?

                """, (service,)).fetchone()

                previous_status = (
                    previous[0]
                    if previous
                    else None
                )

                if status == "UNREACHABLE":

                    statistics["unreachable"] += 1

                    if previous_status == "ONLINE":

                        created = record_backend_outage(
                            connection,
                            service,
                            heartbeat_text,
                            now_text
                        )

                        if created:

                            statistics[
                                "new_outages"
                            ] += 1

                            notifications.append(
                                f"HIGH: {service} "
                                "heartbeat missing."
                            )

                else:

                    statistics["online"] += 1

                    recovered = record_backend_recovery(
                        connection,
                        service,
                        heartbeat_text,
                        now
                    )

                    if recovered:

                        statistics["recoveries"] += 1

                        notifications.append(
                            f"HEARTBEAT RECOVERED: "
                            f"{service}"
                        )

                # Preserve compatibility with the
                # existing monitoring dashboard.

                connection.execute("""
                    INSERT INTO backend_status (

                        service,

                        last_heartbeat,

                        status,

                        updated_at
                    )

                    VALUES (?, ?, ?, ?)

                    ON CONFLICT(service)

                    DO UPDATE SET

                        last_heartbeat =
                            excluded.last_heartbeat,

                        status = excluded.status,

                        updated_at =
                            excluded.updated_at

                """, (

                    service,

                    heartbeat_text,

                    status,

                    now_text
                ))

    for message in notifications:

        print(message, flush=True)

    return statistics


# ==========================================
# LOAD CURRENT BACKEND STATUS
# ==========================================

def load_backend_status():

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        services = pd.read_sql_query("""
            SELECT *

            FROM backend_status

            ORDER BY service

        """, connection)

    if services.empty:

        return services

    now = pd.Timestamp.now(tz="UTC")

    timestamps = pd.to_datetime(
        services["last_heartbeat"],
        utc=True,
        errors="coerce"
    )

    services["heartbeat_age_seconds"] = (
        now - timestamps
    ).dt.total_seconds()

    # Evaluate freshness instead of trusting
    # an old stored ONLINE status.

    def evaluate_status(age):

        if pd.isna(age) or age < 0:

            return "UNKNOWN"

        if age > HEARTBEAT_TIMEOUT:

            return "UNREACHABLE"

        return "ONLINE"

    services["status"] = services[
        "heartbeat_age_seconds"
    ].apply(evaluate_status)

    services["availability_verified"] = False

    return services


# ==========================================
# LOAD OUTAGE HISTORY
# ==========================================

def load_backend_outages(
    limit=100,
    service=None,
    active_only=False
):

    conditions = []

    parameters = []

    if service is not None:

        conditions.append("service = ?")

        parameters.append(service)

    if active_only:

        conditions.append("status = 'ACTIVE'")

    where_clause = ""

    if conditions:

        where_clause = (
            "WHERE " + " AND ".join(conditions)
        )

    parameters.append(
        max(1, min(int(limit), 1000))
    )

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        return pd.read_sql_query(

            f"""
                SELECT *

                FROM backend_outage_history

                {where_clause}

                ORDER BY detected_at DESC, id DESC

                LIMIT ?
            """,

            connection,

            params=parameters
        )
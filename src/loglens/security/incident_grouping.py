import sqlite3

from datetime import timedelta

import pandas as pd

from loglens.storage.database import DB_PATH


GROUPING_WINDOW_SECONDS = 300

ALLOWED_SEVERITIES = {
    "MEDIUM",
    "HIGH",
    "CRITICAL"
}


# ==========================================
# INITIALIZE INCIDENT GROUPING DATABASE
# ==========================================

def initialize_incident_grouping():

    with sqlite3.connect(
        DB_PATH,
        timeout=30
    ) as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS grouped_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                component TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 1,
                description TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'ACTIVE',
                slack_sent INTEGER NOT NULL DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                error_fingerprint TEXT
            )
        """)

        existing_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(grouped_incidents)"
            ).fetchall()
        }

        if "error_fingerprint" not in existing_columns:

            connection.execute("""
                ALTER TABLE grouped_incidents
                ADD COLUMN error_fingerprint TEXT
            """)

            print(
                "Incident grouping column added: "
                "error_fingerprint"
            )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS grouped_incident_events (
                event_id INTEGER PRIMARY KEY,
                incident_id INTEGER NOT NULL,

                FOREIGN KEY (incident_id)
                    REFERENCES grouped_incidents(id)
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_grouped_incidents_lookup
            ON grouped_incidents (
                component,
                event_type,
                severity,
                status,
                last_seen
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_grouped_incident_fingerprint
            ON grouped_incidents (
                component,
                event_type,
                severity,
                error_fingerprint,
                status,
                last_seen
            )
        """)

    print(
        "Incident grouping initialized successfully."
    )


# ==========================================
# GROUP INDIVIDUAL SECURITY EVENTS
# ==========================================

def group_security_event(event):

    severity = str(
        event["severity"]
    ).strip().upper()

    if severity not in ALLOWED_SEVERITIES:
        return None, False

    event_id = int(event["id"])

    component = str(event["component"])

    event_type = str(event["event_type"])

    description = str(event["description"])

    if event_type == "BACKEND_UNREACHABLE":
        return None, False

    error_fingerprint = event.get(
        "error_fingerprint"
    )

    error_fingerprint = (
        None if pd.isna(error_fingerprint)
        else str(error_fingerprint).strip()
    )

    error_fingerprint = (
        error_fingerprint or None
    )

    timestamp = pd.to_datetime(
        event["timestamp"],
        utc=True
    )

    timestamp_text = timestamp.strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    cutoff = (
        timestamp
        - timedelta(seconds=GROUPING_WINDOW_SECONDS)
    ).strftime("%Y-%m-%d %H:%M:%S")

    upper_bound = (
        timestamp
        + timedelta(seconds=GROUPING_WINDOW_SECONDS)
    ).strftime("%Y-%m-%d %H:%M:%S")

    with sqlite3.connect(
        DB_PATH,
        timeout=30
    ) as connection:

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        connection.execute("BEGIN IMMEDIATE")

        # Prevent duplicate event processing.

        existing_event = connection.execute("""
            SELECT incident_id

            FROM grouped_incident_events

            WHERE event_id = ?

        """, (event_id,)).fetchone()

        if existing_event:

            return int(existing_event[0]), False

        # Find an incident with matching technical
        # fingerprint and grouping conditions.

        existing_incident = connection.execute("""
            SELECT id

            FROM grouped_incidents

            WHERE component = ?

              AND event_type = ?

              AND severity = ?

              AND error_fingerprint IS ?

              AND status = 'ACTIVE'

              AND last_seen >= ?

              AND first_seen <= ?

              AND (
                  error_fingerprint IS NOT NULL
                  OR description = ?
              )

            ORDER BY last_seen DESC, id DESC

            LIMIT 1

        """, (
            component,
            event_type,
            severity,
            error_fingerprint,
            cutoff,
            upper_bound,
            description
        )).fetchone()

        if existing_incident:

            incident_id = int(
                existing_incident[0]
            )

            connection.execute("""
                UPDATE grouped_incidents

                SET event_count = event_count + 1,

                    first_seen = MIN(
                        first_seen,
                        ?
                    ),

                    last_seen = MAX(
                        last_seen,
                        ?
                    )

                WHERE id = ?

            """, (
                timestamp_text,
                timestamp_text,
                incident_id
            ))

            is_new = False

        else:

            cursor = connection.execute("""
                INSERT INTO grouped_incidents (
                    component,
                    event_type,
                    severity,
                    first_seen,
                    last_seen,
                    description,
                    error_fingerprint
                )

                VALUES (?, ?, ?, ?, ?, ?, ?)

            """, (
                component,
                event_type,
                severity,
                timestamp_text,
                timestamp_text,
                description,
                error_fingerprint
            ))

            incident_id = cursor.lastrowid

            is_new = True

        # Associate the original security event.

        connection.execute("""
            INSERT INTO grouped_incident_events (
                event_id,
                incident_id
            )

            VALUES (?, ?)

        """, (
            event_id,
            incident_id
        ))

    return incident_id, is_new


# ==========================================
# LOAD GROUPED INCIDENTS
# ==========================================

def load_grouped_incidents(limit=10):

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *

            FROM grouped_incidents

            ORDER BY last_seen DESC, id DESC

            LIMIT ?

        """, connection, params=(
            int(limit),
        ))


# ==========================================
# LOAD ASSOCIATED SECURITY EVENTS
# ==========================================

def load_grouped_incident_events(incident_id):

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT e.*

            FROM security_events e

            INNER JOIN grouped_incident_events g
                ON e.id = g.event_id

            WHERE g.incident_id = ?

            ORDER BY e.timestamp DESC, e.id DESC

        """, connection, params=(
            int(incident_id),
        ))
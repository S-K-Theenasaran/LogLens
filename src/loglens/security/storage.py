import sqlite3

import pandas as pd

from loglens.storage.database import DB_PATH


# ==========================================
# INITIALIZE SECURITY DATABASE
# ==========================================

def initialize_security_database():

    with sqlite3.connect(
        DB_PATH,
        timeout=30
    ) as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                component TEXT NOT NULL,
                source_ip TEXT NOT NULL DEFAULT '',
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                description TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                slack_sent INTEGER NOT NULL DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                log_id INTEGER,
                error_fingerprint TEXT
            )
        """)

        existing_columns = {
            row[1]
            for row in connection.execute(
                "PRAGMA table_info(security_events)"
            ).fetchall()
        }

        new_columns = {
            "log_id": "INTEGER",
            "error_fingerprint": "TEXT"
        }

        for column, definition in new_columns.items():

            if column not in existing_columns:

                connection.execute(
                    f"ALTER TABLE security_events "
                    f"ADD COLUMN {column} {definition}"
                )

                print(
                    f"Security database column added: "
                    f"{column}"
                )

        # Detect obsolete uniqueness constraints.

        indexes = connection.execute("""
            PRAGMA index_list(security_events)
        """).fetchall()

        if any(index[3] == "u" for index in indexes):

            raise RuntimeError(
                "Legacy security event uniqueness constraint "
                "detected. Back up the database and run "
                "scripts/migrate_security_deduplication.py"
            )

        connection.execute("""
            CREATE TABLE IF NOT EXISTS notification_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_severity
            ON security_events(severity, id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_timestamp
            ON security_events(timestamp)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_log_id
            ON security_events(log_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_events_fingerprint
            ON security_events(error_fingerprint)
        """)

        # Deduplicate individual log events.

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_security_event_log_identity

            ON security_events(
                log_id,
                event_type
            )

            WHERE log_id IS NOT NULL
        """)

        # Deduplicate aggregate and historical events.

        connection.execute("""
            CREATE UNIQUE INDEX IF NOT EXISTS
                idx_security_event_legacy_identity

            ON security_events(
                timestamp,
                component,
                source_ip,
                event_type,
                description
            )

            WHERE log_id IS NULL
        """)


# ==========================================
# SAVE SECURITY EVENTS
# ==========================================

def save_security_events(events):

    inserted = 0

    if events.empty:
        return inserted

    with sqlite3.connect(
        DB_PATH,
        timeout=30
    ) as connection:

        for _, row in events.iterrows():

            source_ip = row.get("source_ip")

            component = row.get("component")

            attempts = row.get("failed_attempts", 0)

            log_id = row.get("log_id")

            error_fingerprint = row.get(
                "error_fingerprint"
            )

            log_id = (
                None if pd.isna(log_id)
                else int(log_id)
            )

            error_fingerprint = (
                None if pd.isna(error_fingerprint)
                else str(error_fingerprint).strip()
            )

            error_fingerprint = (
                error_fingerprint or None
            )

            cursor = connection.execute("""
                INSERT INTO security_events (
                    timestamp,
                    component,
                    source_ip,
                    event_type,
                    severity,
                    description,
                    failed_attempts,
                    log_id,
                    error_fingerprint
                )

                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT DO NOTHING

            """, (
                pd.Timestamp(row["timestamp"]).strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),

                "Security" if pd.isna(component)
                else str(component),

                "" if pd.isna(source_ip)
                else str(source_ip),

                str(row["event_type"]),

                str(row["severity"]).strip().upper(),

                str(row["description"]),

                0 if pd.isna(attempts)
                else int(attempts),

                log_id,

                error_fingerprint
            ))

            inserted += cursor.rowcount

    return inserted


# ==========================================
# LOAD ALL SECURITY EVENTS
# ==========================================

def load_security_events():

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *

            FROM security_events

            ORDER BY timestamp DESC, id DESC

        """, connection)


# ==========================================
# GET LATEST SECURITY EVENT ID
# ==========================================

def get_latest_security_event_id():

    with sqlite3.connect(DB_PATH) as connection:

        result = connection.execute("""
            SELECT COALESCE(MAX(id), 0)

            FROM security_events

        """).fetchone()

    return int(result[0])


# ==========================================
# INITIALIZE GROUPING START CHECKPOINT
# ==========================================

def get_grouping_start_id():

    initialize_security_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            INSERT OR IGNORE INTO notification_settings (
                setting_key,
                setting_value
            )

            SELECT
                'incident_grouping_start_id',
                CAST(COALESCE(MAX(id), 0) AS TEXT)

            FROM security_events
        """)

        result = connection.execute("""
            SELECT setting_value

            FROM notification_settings

            WHERE setting_key =
                'incident_grouping_start_id'

        """).fetchone()

    return int(result[0])


# ==========================================
# LOAD UNGROUPED SECURITY EVENTS
# ==========================================

def load_ungrouped_security_events(
    start_id=0,
    limit=100
):

    if limit <= 0:
        raise ValueError(
            "Limit must be greater than zero."
        )

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT e.*

            FROM security_events e

            LEFT JOIN grouped_incident_events g
                ON e.id = g.event_id

            WHERE e.id > ?

              AND (
                  UPPER(e.severity) IN (
                      'HIGH',
                      'CRITICAL'
                  )

                  OR (
                      UPPER(e.severity) = 'MEDIUM'
                      AND e.error_fingerprint IS NOT NULL
                  )
              )

              AND e.event_type !=
                  'BACKEND_UNREACHABLE'

              AND g.event_id IS NULL

            ORDER BY e.id ASC

            LIMIT ?

        """, connection, params=(
            int(start_id),
            int(limit)
        ))


# ==========================================
# LOAD RECENT SERIOUS SECURITY EVENTS
# ==========================================

def load_recent_serious_events(limit=10):

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *

            FROM security_events

            WHERE UPPER(severity)
                IN ('HIGH', 'CRITICAL')

              AND event_type !=
                  'BACKEND_UNREACHABLE'

            ORDER BY timestamp DESC, id DESC

            LIMIT ?

        """, connection, params=(
            int(limit),
        ))


# ==========================================
# NOTIFICATION START TIME
# ==========================================

def get_notification_start_time():

    initialize_security_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            INSERT OR IGNORE INTO notification_settings (
                setting_key,
                setting_value
            )

            VALUES (
                'slack_notification_start',
                CURRENT_TIMESTAMP
            )
        """)

        result = connection.execute("""
            SELECT setting_value

            FROM notification_settings

            WHERE setting_key =
                'slack_notification_start'

        """).fetchone()

    return result[0]


# ==========================================
# LOAD PENDING INDIVIDUAL SLACK NOTIFICATIONS
# ==========================================

def load_pending_alerts(
    notify_after,
    limit=10
):

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *

            FROM security_events

            WHERE UPPER(severity)
                IN ('HIGH', 'CRITICAL')

              AND slack_sent = 0

              AND timestamp >= ?

            ORDER BY timestamp ASC, id ASC

            LIMIT ?

        """, connection, params=(
            notify_after,
            int(limit)
        ))


# ==========================================
# MARK INDIVIDUAL ALERT AS DELIVERED
# ==========================================

def mark_alert_sent(event_id):

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            UPDATE security_events

            SET slack_sent = 1

            WHERE id = ?

        """, (int(event_id),))


# ==========================================
# LOAD PENDING GROUPED SLACK NOTIFICATIONS
# ==========================================

def load_pending_grouped_alerts(
    notify_after,
    limit=10
):

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT
                i.*,
                i.first_seen AS timestamp

            FROM grouped_incidents i

            WHERE UPPER(i.severity)
                IN ('HIGH', 'CRITICAL')

              AND i.slack_sent = 0

              AND i.first_seen >= ?

              AND NOT EXISTS (
                  SELECT 1

                  FROM grouped_incident_events g

                  JOIN security_events e
                      ON e.id = g.event_id

                  WHERE g.incident_id = i.id

                    AND e.slack_sent = 1
              )

            ORDER BY i.first_seen ASC, i.id ASC

            LIMIT ?

        """, connection, params=(
            notify_after,
            int(limit)
        ))


# ==========================================
# MARK GROUPED ALERT AS DELIVERED
# ==========================================

def mark_grouped_alert_sent(incident_id):

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            UPDATE grouped_incidents

            SET slack_sent = 1

            WHERE id = ?

        """, (int(incident_id),))

        connection.execute("""
            UPDATE security_events

            SET slack_sent = 1

            WHERE id IN (
                SELECT event_id

                FROM grouped_incident_events

                WHERE incident_id = ?
            )

        """, (int(incident_id),))


# ==========================================
# LOAD PENDING BACKEND OUTAGE ALERTS
# ==========================================

def load_pending_outage_alerts(
    notify_after,
    limit=10
):

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *

            FROM security_events

            WHERE event_type =
                'BACKEND_UNREACHABLE'

              AND UPPER(severity)
                IN ('HIGH', 'CRITICAL')

              AND slack_sent = 0

              AND timestamp >= ?

            ORDER BY timestamp ASC, id ASC

            LIMIT ?

        """, connection, params=(
            notify_after,
            int(limit)
        ))
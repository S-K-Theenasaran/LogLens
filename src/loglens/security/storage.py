import sqlite3
import pandas as pd

from loglens.storage.database import DB_PATH


def initialize_security_database():

    with sqlite3.connect(DB_PATH) as connection:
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

                UNIQUE(
                    timestamp,
                    component,
                    source_ip,
                    event_type,
                    description
                )
            )
        """)


def save_security_events(events):

    inserted = 0

    with sqlite3.connect(DB_PATH) as connection:

        for _, row in events.iterrows():

            source_ip = row.get("source_ip")
            component = row.get("component")
            attempts = row.get("failed_attempts", 0)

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
                str(row["severity"]),
                str(row["description"]),
                0 if pd.isna(attempts)
                else int(attempts)
            ))

            inserted += cursor.rowcount

    return inserted


def load_security_events():

    with sqlite3.connect(DB_PATH) as connection:
        return pd.read_sql_query("""
            SELECT *
            FROM security_events
            ORDER BY timestamp DESC, id DESC
        """, connection)
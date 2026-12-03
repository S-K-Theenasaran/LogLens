import sqlite3

import pandas as pd

from loglens.storage.database import DB_PATH
from loglens.security.storage import (
    initialize_security_database,
)


HEARTBEAT_TIMEOUT = 45


def initialize_heartbeat_monitor():

    initialize_security_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS backend_status (
                service TEXT PRIMARY KEY,
                last_heartbeat TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)


def check_backend_heartbeats():

    now = pd.Timestamp.now(tz="UTC").tz_localize(None)
    now_text = now.strftime("%Y-%m-%d %H:%M:%S")

    with sqlite3.connect(DB_PATH) as connection:

        heartbeats = connection.execute("""
            SELECT component, MAX(timestamp)
            FROM live_log_entries
            WHERE message = 'Backend heartbeat'
            GROUP BY component
        """).fetchall()

        for service, last_heartbeat in heartbeats:

            last_seen = pd.to_datetime(last_heartbeat)

            age = (now - last_seen).total_seconds()

            if age < 0:
                continue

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
                previous[0] if previous else None
            )

            if (
                status == "UNREACHABLE"
                and previous_status == "ONLINE"
            ):

                connection.execute("""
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
                    0,
                ))

                print(
                    f"HIGH: {service} is unreachable."
                )

            elif (
                status == "ONLINE"
                and previous_status == "UNREACHABLE"
            ):

                print(f"RECOVERED: {service}")

            connection.execute("""
                INSERT INTO backend_status (
                    service,
                    last_heartbeat,
                    status,
                    updated_at
                )
                VALUES (?, ?, ?, ?)
                ON CONFLICT(service) DO UPDATE SET
                    last_heartbeat = excluded.last_heartbeat,
                    status = excluded.status,
                    updated_at = excluded.updated_at
            """, (
                service,
                last_heartbeat,
                status,
                now_text,
            ))


def load_backend_status():

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *
            FROM backend_status
            ORDER BY service
        """, connection)
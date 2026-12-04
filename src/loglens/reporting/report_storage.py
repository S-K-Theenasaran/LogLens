import sqlite3
import hashlib
import json

from loglens.storage.database import DB_PATH


def initialize_report_database():

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS incident_reports (
                report_key TEXT PRIMARY KEY,
                event_type TEXT NOT NULL,
                affected_service TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                summary TEXT NOT NULL,
                impact TEXT NOT NULL,
                recommendation TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)

    print("AI report database initialized successfully.")


def generate_report_key(incident):

    serialized = json.dumps(
        incident,
        sort_keys=True,
        default=str
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


def save_incident_report(incident, report):

    report_key = generate_report_key(incident)

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            INSERT INTO incident_reports (
                report_key,
                event_type,
                affected_service,
                severity,
                title,
                summary,
                impact,
                recommendation
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(report_key) DO NOTHING
        """, (
            report_key,
            str(incident["event_type"]),
            str(incident["affected_service"]),
            str(incident["severity"]).strip().upper(),
            str(report["title"]),
            str(report["summary"]),
            str(report["impact"]),
            str(report["recommendation"])
        ))

    return report_key


def load_incident_report(incident):

    report_key = generate_report_key(incident)

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        result = connection.execute("""
            SELECT *
            FROM incident_reports
            WHERE report_key = ?
        """, (report_key,)).fetchone()

    if result is None:
        return None

    report = dict(result)

    report["risk_level"] = report["severity"].title()

    return report
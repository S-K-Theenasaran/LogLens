import sqlite3
import hashlib
import json

from contextlib import contextmanager
from datetime import datetime, timezone

from loglens.storage.database import DB_PATH


# ==========================================
# REPORT REVISION VERSION
# ==========================================

REPORT_REVISION_VERSION = 3


# ==========================================
# DATABASE CONNECTION
# ==========================================

@contextmanager
def database_connection(db_path=None):

    connection = sqlite3.connect(
        db_path if db_path is not None else DB_PATH,
        timeout=30
    )

    connection.row_factory = sqlite3.Row

    try:

        yield connection

        connection.commit()

    except Exception:

        connection.rollback()

        raise

    finally:

        connection.close()


# ==========================================
# INITIALIZE REPORT DATABASE
# ==========================================

def initialize_report_database(db_path=None):

    with database_connection(db_path) as connection:

        # Preserve historical AI reports.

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

        # Complete customer-facing incident reports.

        connection.execute("""

            CREATE TABLE IF NOT EXISTS technical_incident_reports (

                incident_id INTEGER NOT NULL,

                evidence_revision TEXT NOT NULL,

                affected_service TEXT NOT NULL,

                severity TEXT NOT NULL,

                title TEXT NOT NULL,

                error_summary TEXT NOT NULL,

                report_status TEXT NOT NULL,

                ai_summary_available INTEGER NOT NULL
                    DEFAULT 0,

                relevant_log_count INTEGER NOT NULL
                    DEFAULT 0,

                report_json TEXT NOT NULL,

                provider TEXT,

                model TEXT,

                created_at TEXT NOT NULL,

                updated_at TEXT NOT NULL,

                PRIMARY KEY (
                    incident_id,
                    evidence_revision
                )
            )

        """)

        connection.execute("""

            CREATE INDEX IF NOT EXISTS
                idx_technical_reports_updated

            ON technical_incident_reports (
                updated_at DESC
            )

        """)

        connection.execute("""

            CREATE INDEX IF NOT EXISTS
                idx_technical_reports_severity

            ON technical_incident_reports (
                severity
            )

        """)

    print("AI report database initialized successfully.")


# ==========================================
# LEGACY REPORT KEY GENERATION
# ==========================================

def generate_report_key(incident):

    serialized = json.dumps(
        incident,
        sort_keys=True,
        default=str
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


# ==========================================
# SAVE LEGACY INCIDENT REPORT
# ==========================================

def save_incident_report(incident, report):

    report_key = generate_report_key(incident)

    with database_connection() as connection:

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

            str(
                incident["severity"]
            ).strip().upper(),

            str(report["title"]),

            str(report["summary"]),

            str(report["impact"]),

            str(report["recommendation"])
        ))

    return report_key


# ==========================================
# LOAD LEGACY INCIDENT REPORT
# ==========================================

def load_incident_report(incident):

    report_key = generate_report_key(incident)

    with database_connection() as connection:

        result = connection.execute("""

            SELECT *

            FROM incident_reports

            WHERE report_key = ?

        """, (
            report_key,
        )).fetchone()

    if result is None:

        return None

    report = dict(result)

    report["risk_level"] = (
        report["severity"].title()
    )

    return report


# ==========================================
# GENERATE EVIDENCE REVISION
# ==========================================

def generate_evidence_revision(context):

    evidence_groups = {}

    # Include all classified evidence categories.

    fields = [

        "direct_error_logs",

        "matching_error_logs",

        "related_service_logs",

        "cross_service_logs"
    ]

    for field in fields:

        logs = context.get(field) or []

        serialized_logs = [

            json.dumps(
                log,
                sort_keys=True,
                default=str
            )

            for log in logs
        ]

        # Prevent changes in log ordering from
        # unnecessarily invalidating the report.

        evidence_groups[field] = sorted(
            serialized_logs
        )

    revision_data = {

        "revision_version": REPORT_REVISION_VERSION,

        "incident_id": context.get(
            "incident_id"
        ),

        "affected_service": context.get(
            "affected_service"
        ),

        "event_type": context.get(
            "event_type"
        ),

        "severity": context.get(
            "severity"
        ),

        "description": context.get(
            "description"
        ),

        "primary_error": context.get(
            "primary_error"
        ),

        "error_fingerprint": context.get(
            "error_fingerprint"
        ),

        "first_seen": context.get(
            "first_seen"
        ),

        "last_seen": context.get(
            "last_seen"
        ),

        "occurrence_count": context.get(
            "occurrence_count"
        ),

        "evidence_quality": context.get(
            "evidence_quality"
        ),

        "technical_details": context.get(
            "technical_details", {}
        ),

        "environment_context": context.get(
            "environment_context", {}
        ),

        "missing_evidence": sorted(
            context.get("missing_evidence") or []
        ),

        "evidence": evidence_groups
    }

    serialized = json.dumps(
        revision_data,
        sort_keys=True,
        default=str
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


# ==========================================
# SAVE COMPLETE TECHNICAL REPORT
# ==========================================


def save_technical_report(
    context,
    report,
    db_path=None,
    replace_existing=False
):

    incident_id = context.get("incident_id")

    if incident_id is None:
        raise ValueError("Incident ID is required.")

    if report.get("incident_id") != incident_id:
        raise ValueError("Incident ID mismatch.")

    if (
        report.get("affected_service")
        != context.get("affected_service")
    ):
        raise ValueError("Affected service mismatch.")

    if (
        str(report.get("severity", "")).upper()
        != str(context.get("severity", "")).upper()
    ):
        raise ValueError("Incident severity mismatch.")

    evidence_revision = generate_evidence_revision(
        context
    )

    now = datetime.now(timezone.utc).isoformat()

    stored_report = {
        **report,
        "evidence_revision": evidence_revision,
        "report_revision_version": REPORT_REVISION_VERSION,
        "execution_authorized": False,
        "solution_verified": False,
        "requires_human_approval": True
    }

    report_json = json.dumps(
        stored_report,
        ensure_ascii=False,
        default=str
    )

    with database_connection(db_path) as connection:

        connection.execute("""

            INSERT INTO technical_incident_reports (
                incident_id,
                evidence_revision,
                affected_service,
                severity,
                title,
                error_summary,
                report_status,
                ai_summary_available,
                relevant_log_count,
                report_json,
                provider,
                model,
                created_at,
                updated_at
            )

            VALUES (
                ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?
            )

            ON CONFLICT (
                incident_id,
                evidence_revision
            )

            DO UPDATE SET
                title = excluded.title,
                error_summary = excluded.error_summary,
                report_status = excluded.report_status,
                ai_summary_available =
                    excluded.ai_summary_available,
                relevant_log_count =
                    excluded.relevant_log_count,
                report_json = excluded.report_json,
                provider = excluded.provider,
                model = excluded.model,
                updated_at = excluded.updated_at

            WHERE
                excluded.ai_summary_available = 1

                AND excluded.report_status != 'REJECTED'

                AND (
                    technical_incident_reports
                        .ai_summary_available = 0

                    OR ? = 1
                )

        """, (
            incident_id,
            evidence_revision,
            report["affected_service"],
            report["severity"],
            report["title"],
            report["error_summary"],
            report["report_status"],
            int(
                report.get("ai_summary_available", False)
            ),
            report.get("relevant_log_count", 0),
            report_json,
            report.get("provider"),
            report.get("model"),
            now,
            now,
            int(replace_existing)
        ))

    return evidence_revision

# ==========================================
# DESERIALIZE STORED REPORT
# ==========================================

def deserialize_report(row):

    if row is None:

        return None

    report = json.loads(
        row["report_json"]
    )

    report["evidence_revision"] = (
        row["evidence_revision"]
    )

    report["created_at"] = (
        row["created_at"]
    )

    report["updated_at"] = (
        row["updated_at"]
    )

    return report


# ==========================================
# LOAD TECHNICAL INCIDENT REPORT
# ==========================================

def load_technical_report(
    incident_id,
    evidence_revision=None,
    db_path=None
):

    with database_connection(db_path) as connection:

        if evidence_revision is not None:

            result = connection.execute("""

                SELECT *

                FROM technical_incident_reports

                WHERE incident_id = ?

                AND evidence_revision = ?

            """, (

                incident_id,

                evidence_revision

            )).fetchone()

        else:

            result = connection.execute("""

                SELECT *

                FROM technical_incident_reports

                WHERE incident_id = ?

                ORDER BY created_at DESC,
                         rowid DESC

                LIMIT 1

            """, (

                incident_id,

            )).fetchone()

    return deserialize_report(result)


# ==========================================
# CHECK COMPLETED AI REPORT
# ==========================================

def has_completed_technical_report(
    context,
    db_path=None
):

    incident_id = context.get(
        "incident_id"
    )

    revision = generate_evidence_revision(
        context
    )

    report = load_technical_report(

        incident_id,

        revision,

        db_path
    )

    if report is None:

        return False

    return report.get(
        "ai_summary_available"
    ) is True


# ==========================================
# LOAD RECENT TECHNICAL REPORTS
# ==========================================

def load_recent_technical_reports(
    limit=10,
    severity=None,
    affected_service=None,
    db_path=None
):

    limit = max(
        1,
        min(int(limit), 500)
    )

    # Return only the most recently created
    # evidence revision for each incident.

    conditions = [

        """

        NOT EXISTS (

            SELECT 1

            FROM technical_incident_reports AS newer

            WHERE newer.incident_id = current.incident_id

            AND (

                newer.created_at > current.created_at

                OR (

                    newer.created_at = current.created_at

                    AND newer.rowid > current.rowid
                )
            )
        )

        """
    ]

    parameters = []

    if severity is not None:

        conditions.append(
            "current.severity = ?"
        )

        parameters.append(
            str(severity).strip().upper()
        )

    if affected_service is not None:

        conditions.append(
            "current.affected_service = ?"
        )

        parameters.append(
            affected_service
        )

    where_clause = " AND ".join(
        conditions
    )

    parameters.append(limit)

    with database_connection(db_path) as connection:

        results = connection.execute(

            f"""

            SELECT current.*

            FROM technical_incident_reports AS current

            WHERE {where_clause}

            ORDER BY current.updated_at DESC,
                     current.rowid DESC

            LIMIT ?

            """,

            parameters

        ).fetchall()

    return [

        deserialize_report(row)

        for row in results
    ]


# ==========================================
# LOAD PENDING TECHNICAL REPORTS
# ==========================================

def load_pending_technical_reports(
    limit=20,
    db_path=None
):

    limit = max(
        1,
        min(int(limit), 500)
    )

    with database_connection(db_path) as connection:

        results = connection.execute("""

            SELECT current.*

            FROM technical_incident_reports AS current

            WHERE current.ai_summary_available = 0

            AND NOT EXISTS (

                SELECT 1

                FROM technical_incident_reports AS newer

                WHERE newer.incident_id = current.incident_id

                AND (

                    newer.created_at > current.created_at

                    OR (

                        newer.created_at = current.created_at

                        AND newer.rowid > current.rowid
                    )
                )
            )

            ORDER BY

                CASE current.severity

                    WHEN 'CRITICAL' THEN 1

                    WHEN 'HIGH' THEN 2

                    WHEN 'MEDIUM' THEN 3

                    WHEN 'LOW' THEN 4

                    ELSE 5

                END,

                current.created_at ASC

            LIMIT ?

        """, (
            limit,
        )).fetchall()

    return [

        deserialize_report(row)

        for row in results
    ]
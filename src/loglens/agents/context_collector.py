import sqlite3

from contextlib import closing
from datetime import datetime, timedelta, timezone

from loglens.storage.database import DB_PATH


DIRECT_EVIDENCE_LIMIT = 20
MATCHING_LOG_LIMIT = 30
RELATED_LOG_LIMIT = 30
CROSS_SERVICE_LIMIT = 20
CONTEXT_WINDOW_SECONDS = 300


class ContextCollector:

    # ==========================================
    # NORMALIZE TIMESTAMP
    # ==========================================

    def normalize_timestamp(self, value):

        timestamp = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if timestamp.tzinfo is None:

            timestamp = timestamp.replace(
                tzinfo=timezone.utc
            )

        return timestamp.astimezone(timezone.utc)

    # ==========================================
    # NORMALIZE ERROR MESSAGE
    # ==========================================

    def normalize_message(self, message):

        return " ".join(
            str(message or "").strip().split()
        )

    # ==========================================
    # CHECK WHETHER AN ERROR MATCHES
    # ==========================================

    def is_matching_error(
        self,
        log,
        incident,
        direct_logs
    ):

        if log.get("component") != incident["component"]:

            return False

        log_fingerprint = log.get(
            "error_fingerprint"
        )

        incident_fingerprint = incident.get(
            "error_fingerprint"
        )

        known_fingerprints = {

            item.get("error_fingerprint")

            for item in direct_logs

            if item.get("error_fingerprint")
        }

        if incident_fingerprint:

            known_fingerprints.add(
                incident_fingerprint
            )

        # Prefer exact fingerprint matching.

        if log_fingerprint and known_fingerprints:

            return (
                log_fingerprint in known_fingerprints
            )

        # Support historical logs without fingerprints.

        known_messages = {

            self.normalize_message(
                item.get("message")
            )

            for item in direct_logs

            if item.get("message")
        }

        description = self.normalize_message(
            incident.get("description")
        )

        if description:

            known_messages.add(description)

        message = self.normalize_message(
            log.get("message")
        )

        return bool(
            message
            and message in known_messages
        )

    # ==========================================
    # ADD EVIDENCE CLASSIFICATION
    # ==========================================

    def classify_log(
        self,
        log,
        relationship
    ):

        return {

            **log,

            "evidence_relationship": relationship,

            "causal_relationship_confirmed": False
        }

    # ==========================================
    # COLLECT INCIDENT CONTEXT
    # ==========================================

    def collect(self, incident_id):

        with closing(
            sqlite3.connect(DB_PATH, timeout=30)
        ) as connection:

            connection.row_factory = sqlite3.Row

            connection.execute("BEGIN")

            incident = connection.execute("""
                SELECT *
                FROM grouped_incidents
                WHERE id = ?
            """, (
                int(incident_id),
            )).fetchone()

            if incident is None:

                return {
                    "status": "NOT_FOUND",
                    "incident_id": incident_id,
                    "message": "Incident not found."
                }

            incident = dict(incident)

            service = incident["component"]

            first_seen = self.normalize_timestamp(
                incident["first_seen"]
            )

            last_seen = self.normalize_timestamp(
                incident["last_seen"]
            )

            context_start = (
                first_seen
                - timedelta(
                    seconds=CONTEXT_WINDOW_SECONDS
                )
            )

            context_end = min(
                last_seen,
                datetime.now(timezone.utc)
            )

            # ======================================
            # ORIGINAL LINKED LOGS
            # ======================================

            direct_rows = connection.execute("""

                SELECT DISTINCT

                    l.id AS log_id,

                    l.timestamp,

                    l.level,

                    l.component,

                    l.message,

                    l.raw_log,

                    l.exception_type,

                    l.error_code,

                    l.programming_language,

                    l.source_file,

                    l.source_line,

                    l.source_column,

                    l.stack_trace,

                    l.error_fingerprint

                FROM grouped_incident_events g

                JOIN security_events e
                    ON e.id = g.event_id

                JOIN live_log_entries l
                    ON l.id = e.log_id

                WHERE g.incident_id = ?

                ORDER BY l.timestamp DESC,
                         l.id DESC

                LIMIT ?

            """, (
                int(incident_id),
                DIRECT_EVIDENCE_LIMIT
            )).fetchall()

            direct_logs = [

                self.classify_log(
                    dict(row),
                    "DIRECTLY_LINKED"
                )

                for row in direct_rows
            ]
                        # Retrieve original evidence from the ML window.

            ml_alert = None

            if incident["event_type"] == "ML_ANOMALY":

                fingerprint = str(
                    incident.get("error_fingerprint") or ""
                )

                if fingerprint.startswith("ml-alert:"):

                    alert_id = int(
                        fingerprint.split(":", 1)[1]
                    )

                    ml_alert = connection.execute("""
                        SELECT *
                        FROM live_anomaly_alerts
                        WHERE id = ?
                    """, (alert_id,)).fetchone()

                if ml_alert is not None:

                    ml_alert = dict(ml_alert)

                    context_start = self.normalize_timestamp(
                        ml_alert["window_start"]
                    )

                    context_end = self.normalize_timestamp(
                        ml_alert["window_end"]
                    )

                    window_logs = connection.execute("""
                        SELECT
                            id AS log_id,
                            timestamp,
                            level,
                            component,
                            message,
                            raw_log,
                            exception_type,
                            error_code,
                            programming_language,
                            source_file,
                            source_line,
                            source_column,
                            stack_trace,
                            error_fingerprint
                        FROM live_log_entries
                        WHERE component = ?
                          AND datetime(timestamp) >= datetime(?)
                          AND datetime(timestamp) < datetime(?)
                        ORDER BY
                            CASE
                                WHEN UPPER(level) IN (
                                    'ERROR', 'CRITICAL', 'FATAL'
                                ) THEN 0
                                WHEN UPPER(level) IN (
                                    'WARNING', 'WARN'
                                ) THEN 1
                                ELSE 2
                            END,
                            timestamp DESC,
                            id DESC
                        LIMIT ?
                    """, (
                        service,
                        context_start.isoformat(),
                        context_end.isoformat(),
                        DIRECT_EVIDENCE_LIMIT
                    )).fetchall()

                    direct_logs = [
                        self.classify_log(
                            dict(row),
                            "ML_WINDOW_SAMPLE"
                        )
                        for row in window_logs
                    ]

            # ======================================
            # COLLECT MATCHING SAVED ERROR EXAMPLES
            # ======================================

            sample_errors = []

            sample_table = connection.execute("""
                SELECT 1
                FROM sqlite_master
                WHERE type = 'table'
                  AND name = 'dashboard_sample_errors'
            """).fetchone()

            if sample_table:

                sample_rows = connection.execute("""
                    SELECT DISTINCT
                        s.id AS sample_id,
                        s.name,
                        s.component,
                        s.helpful_note

                    FROM grouped_incident_events g

                    JOIN security_events e
                        ON e.id = g.event_id

                    JOIN live_log_entries l
                        ON l.id = e.log_id

                    JOIN dashboard_sample_errors s
                        ON s.component = l.component

                    WHERE g.incident_id = ?

                      AND TRIM(s.sample_log) != ''

                      AND datetime(l.timestamp) >=
                          datetime(s.created_at)

                      AND UPPER(TRIM(l.level)) IN (
                          'WARNING',
                          'WARN',
                          'ERROR',
                          'CRITICAL',
                          'FATAL'
                      )

                      AND instr(
                          LOWER(l.message),
                          LOWER(s.sample_log)
                      ) > 0

                    ORDER BY s.id

                    LIMIT 3

                """, (int(incident_id),)).fetchall()

                sample_errors = [
                    {
                        **dict(row),

                        "source": "USER_PROVIDED_HINT",

                        "root_cause_confirmed": False
                    }

                    for row in sample_rows
                ]


            # ======================================
            # ADDITIONAL SAME-SERVICE EVIDENCE
            # ======================================

            matching_logs = []

            related_logs = []

            same_service_cursor = connection.execute("""

                SELECT

                    l.id AS log_id,

                    l.timestamp,

                    l.level,

                    l.component,

                    l.message,

                    l.raw_log,

                    l.exception_type,

                    l.error_code,

                    l.programming_language,

                    l.source_file,

                    l.source_line,

                    l.source_column,

                    l.stack_trace,

                    l.error_fingerprint

                FROM live_log_entries l

                WHERE l.component = ?

                  AND datetime(l.timestamp)
                      BETWEEN datetime(?)
                      AND datetime(?)

                  AND UPPER(l.level) IN (
                      'WARNING',
                      'WARN',
                      'ERROR',
                      'CRITICAL',
                      'FATAL'
                  )

                  AND NOT EXISTS (

                      SELECT 1

                      FROM grouped_incident_events g

                      JOIN security_events e
                          ON e.id = g.event_id

                      WHERE g.incident_id = ?

                        AND e.log_id = l.id
                  )

                ORDER BY l.timestamp DESC,
                         l.id DESC

            """, (

                service,

                context_start.isoformat(),

                context_end.isoformat(),

                int(incident_id)
            ))

            for row in same_service_cursor:
                if ml_alert is not None:
                    continue
                log = dict(row)

                is_match = self.is_matching_error(
                    log,
                    incident,
                    direct_logs
                )

                if is_match:

                    if len(matching_logs) < MATCHING_LOG_LIMIT:

                        matching_logs.append(

                            self.classify_log(

                                log,

                                "MATCHING_ERROR"
                            )
                        )

                else:

                    if len(related_logs) < RELATED_LOG_LIMIT:

                        related_logs.append(

                            self.classify_log(

                                log,

                                "SAME_SERVICE_TEMPORAL_MATCH"
                            )
                        )

                if (

                    len(matching_logs) >= MATCHING_LOG_LIMIT

                    and len(related_logs) >= RELATED_LOG_LIMIT
                ):

                    break

            # ======================================
            # FAILURES FROM OTHER SERVICES
            # ======================================

            cross_service_rows = connection.execute("""

                SELECT

                    id AS log_id,

                    timestamp,

                    level,

                    component,

                    message,

                    raw_log,

                    exception_type,

                    error_code,

                    programming_language,

                    source_file,

                    source_line,

                    source_column,

                    stack_trace,

                    error_fingerprint

                FROM live_log_entries

                WHERE component != ?

                  AND datetime(timestamp)
                      BETWEEN datetime(?)
                      AND datetime(?)

                  AND UPPER(level) IN (
                      'ERROR',
                      'CRITICAL',
                      'FATAL'
                  )

                ORDER BY timestamp DESC,
                         id DESC

                LIMIT ?

            """, (

                service,

                context_start.isoformat(),

                context_end.isoformat(),

                CROSS_SERVICE_LIMIT

            )).fetchall()

            cross_service_logs = [

                self.classify_log(

                    dict(row),

                    "CROSS_SERVICE_TEMPORAL_MATCH"
                )

                for row in cross_service_rows
            ]

            # ======================================
            # ASSOCIATED SECURITY EVENTS
            # ======================================

            event_rows = connection.execute("""

                SELECT

                    e.id AS event_id,

                    e.timestamp,

                    e.component,

                    e.event_type,

                    e.severity,

                    e.description,

                    e.log_id

                FROM grouped_incident_events g

                JOIN security_events e
                    ON e.id = g.event_id

                WHERE g.incident_id = ?

                ORDER BY e.timestamp DESC,
                         e.id DESC

                LIMIT ?

            """, (

                int(incident_id),

                DIRECT_EVIDENCE_LIMIT

            )).fetchall()

            associated_events = [

                dict(row)

                for row in event_rows
            ]

        # ==========================================
        # BUILD PRIMARY ERROR EVIDENCE
        # ==========================================

        primary_error_logs = (

            direct_logs

            + matching_logs
        )

        primary_error_logs.sort(

            key=lambda log: (

                str(log.get("timestamp") or ""),

                log.get("log_id") or 0
            )
        )

        related_logs.sort(

            key=lambda log: (

                str(log.get("timestamp") or ""),

                log.get("log_id") or 0
            )
        )

        cross_service_logs.sort(

            key=lambda log: (

                str(log.get("timestamp") or ""),

                log.get("log_id") or 0
            )
        )

        # ==========================================
        # IDENTIFY TECHNICAL DETAILS
        # ==========================================

        exceptions = sorted({

            log["exception_type"]

            for log in primary_error_logs

            if log.get("exception_type")
        })

        error_codes = sorted({

            log["error_code"]

            for log in primary_error_logs

            if log.get("error_code")
        })

        affected_files = sorted({

            log["source_file"]

            for log in primary_error_logs

            if log.get("source_file")
        })

        programming_languages = sorted({

            log["programming_language"]

            for log in primary_error_logs

            if log.get("programming_language")
        })

        related_services = sorted({

            log["component"]

            for log in cross_service_logs

            if log.get("component")
        })

        # ==========================================
        # ASSESS AVAILABLE EVIDENCE
        # ==========================================

        missing_evidence = []

        if direct_logs:

            evidence_quality = "DIRECT"

        elif matching_logs:

            evidence_quality = "MATCHING"

        else:

            evidence_quality = "LIMITED"

        if not direct_logs:

            missing_evidence.append(
                "No original logs directly linked "
                "to this incident."
            )

        if not primary_error_logs:

            missing_evidence.append(
                "No matching primary error logs available."
            )

        if not exceptions:

            missing_evidence.append(
                "No explicit exception type available."
            )

        if not error_codes:

            missing_evidence.append(
                "No explicit error code available."
            )

        if not affected_files:

            missing_evidence.append(
                "No source file identified."
            )

        if not any(

            log.get("stack_trace")

            for log in primary_error_logs
        ):

            missing_evidence.append(
                "No stack trace available."
            )

        missing_evidence.append(
            "Application environment has not been supplied."
        )

        # ==========================================
        # IDENTIFY PRIMARY ERROR DESCRIPTION
        # ==========================================

        primary_error = incident.get(
            "description", ""
        )

        # ==========================================
        # BUILD COMPLETE CONTEXT
        # ==========================================

        return {

            "status": "SUCCESS",

            "incident_id": int(incident_id),

            "affected_service": service,

            "event_type": incident["event_type"],

            "severity": incident["severity"],

            "description": incident["description"],

            "primary_error": primary_error,

            "error_fingerprint": incident.get(
                "error_fingerprint"
            ),

            "first_seen": first_seen.isoformat(),

            "last_seen": last_seen.isoformat(),

            "occurrence_count": incident[
                "event_count"
            ],

            "evidence_quality": evidence_quality,

            "context_window": {

                "start": context_start.isoformat(),

                "end": context_end.isoformat()
            },

            "technical_details": {

                "exception_types": exceptions,

                "error_codes": error_codes,

                "affected_files": affected_files,

                "programming_languages": (
                    programming_languages
                )
            },
            "ml_anomaly": (
    {
        "classification": ml_alert["classification"],
        "summary": ml_alert["summary"],
        "window_start": ml_alert["window_start"],
        "window_end": ml_alert["window_end"],
        "total_logs": ml_alert["total_logs"],
        "error_count": ml_alert["error_count"],
        "critical_count": ml_alert["critical_count"],
        "confirmed_failure": False
    }
    if ml_alert is not None
    else None
),

            # Direct incident evidence.

            "direct_error_logs": direct_logs,

            # Additional occurrences of the same error.

            "matching_error_logs": matching_logs,

            # Combined primary evidence.

            "primary_error_logs": primary_error_logs,

            # Other activity from the same application.

            "related_service_logs": related_logs,

            # Potentially related application failures.

            "cross_service_logs": cross_service_logs,

            "direct_log_count": len(direct_logs),

            "matching_log_count": len(matching_logs),

            "primary_log_count": len(primary_error_logs),

            "related_log_count": len(related_logs),

            "cross_service_log_count": len(
                cross_service_logs
            ),

            "sample_errors": sample_errors,

            "associated_events": associated_events,

            "related_services": related_services,

            "missing_evidence": missing_evidence,

            "correlation_confirmed": False,

            "root_cause_confirmed": False
        }
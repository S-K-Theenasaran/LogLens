import sqlite3

from loglens.storage.database import DB_PATH


class DetectionAgent:

    def __init__(self, evidence_limit=10):

        if evidence_limit <= 0:
            raise ValueError(
                "Evidence limit must be greater than zero."
            )

        self.evidence_limit = evidence_limit

    # ==========================================
    # LOAD INCIDENT INFORMATION
    # ==========================================

    def load_incident(self, incident_id):

        with sqlite3.connect(DB_PATH) as connection:

            connection.row_factory = sqlite3.Row

            incident = connection.execute("""
                SELECT *

                FROM grouped_incidents

                WHERE id = ?

            """, (int(incident_id),)).fetchone()

        if incident is None:
            return None

        return dict(incident)

    # ==========================================
    # COLLECT ORIGINAL TECHNICAL EVIDENCE
    # ==========================================

    def collect_evidence(self, incident_id):

        with sqlite3.connect(DB_PATH) as connection:

            connection.row_factory = sqlite3.Row

            rows = connection.execute("""
                SELECT
                    e.id AS security_event_id,
                    e.log_id,
                    e.timestamp,
                    e.component,
                    e.event_type,
                    e.severity,
                    e.description,
                    e.error_fingerprint,

                    l.level,
                    l.message,
                    l.raw_log,
                    l.exception_type,
                    l.error_code,
                    l.programming_language,
                    l.source_file,
                    l.source_line,
                    l.source_column,
                    l.stack_trace,
                    l.has_stack_trace

                FROM grouped_incident_events g

                INNER JOIN security_events e
                    ON e.id = g.event_id

                LEFT JOIN live_log_entries l
                    ON l.id = e.log_id

                WHERE g.incident_id = ?

                ORDER BY e.timestamp DESC, e.id DESC

                LIMIT ?

            """, (
                int(incident_id),
                self.evidence_limit
            )).fetchall()

        return [
            dict(row)
            for row in rows
        ]

    # ==========================================
    # IDENTIFY PRIMARY TECHNICAL ERROR
    # ==========================================

    def identify_technical_error(self, evidence):

        for event in evidence:

            if (
                event.get("exception_type")
                or event.get("error_code")
                or event.get("message")
            ):

                return {
                    "exception_type": event.get(
                        "exception_type"
                    ),

                    "error_code": event.get(
                        "error_code"
                    ),

                    "programming_language": (
                        event.get("programming_language")
                        or "Unknown"
                    ),

                    "source_file": event.get(
                        "source_file"
                    ),

                    "source_line": event.get(
                        "source_line"
                    ),

                    "source_column": event.get(
                        "source_column"
                    ),

                    "message": event.get(
                        "message"
                    ),

                    "stack_trace": event.get(
                        "stack_trace"
                    ),

                    "has_stack_trace": bool(
                        event.get("has_stack_trace")
                    ),

                    "original_log_id": event.get(
                        "log_id"
                    )
                }

        return {
            "exception_type": None,
            "error_code": None,
            "programming_language": "Unknown",
            "source_file": None,
            "source_line": None,
            "source_column": None,
            "message": None,
            "stack_trace": None,
            "has_stack_trace": False,
            "original_log_id": None
        }

    # ==========================================
    # ASSESS EVIDENCE AVAILABILITY
    # ==========================================

    def assess_evidence(self, evidence, technical_error):

        linked_logs = sum(
            1
            for event in evidence
            if event.get("raw_log") is not None
        )

        available = {
            "original_logs": linked_logs > 0,

            "exception_type": bool(
                technical_error.get("exception_type")
            ),

            "error_code": bool(
                technical_error.get("error_code")
            ),

            "programming_language": (
                technical_error.get(
                    "programming_language"
                ) not in {None, "", "Unknown"}
            ),

            "source_file": bool(
                technical_error.get("source_file")
            ),

            "stack_trace": bool(
                technical_error.get("stack_trace")
            )
        }

        missing = [
            name
            for name, present in available.items()
            if not present
        ]

        if linked_logs == 0:

            evidence_quality = "LIMITED"

        elif (
            available["exception_type"]
            or available["error_code"]
        ):

            evidence_quality = "SPECIFIC"

        else:

            evidence_quality = "GENERAL"

        return {
            "evidence_quality": evidence_quality,
            "collected_events": len(evidence),
            "linked_original_logs": linked_logs,
            "available_fields": available,
            "missing_fields": missing
        }

    # ==========================================
    # EXECUTE DETECTION AGENT
    # ==========================================

    def run(self, incident_id):

        incident = self.load_incident(
            incident_id
        )

        if incident is None:

            return {
                "agent": "DetectionAgent",
                "status": "NOT_FOUND",
                "incident_id": int(incident_id),
                "message": "Incident does not exist"
            }

        evidence = self.collect_evidence(
            incident_id
        )

        technical_error = (
            self.identify_technical_error(evidence)
        )

        evidence_assessment = self.assess_evidence(
            evidence,
            technical_error
        )

        return {
            "agent": "DetectionAgent",

            "status": "SUCCESS",

            "incident_id": incident["id"],

            "affected_service": incident["component"],

            "event_type": incident["event_type"],

            "severity": incident["severity"],

            "error_fingerprint": incident.get(
                "error_fingerprint"
            ),

            "description": incident["description"],

            "first_seen": incident["first_seen"],

            "last_seen": incident["last_seen"],

            "occurrence_count": incident["event_count"],

            "technical_error": technical_error,

            "evidence_assessment": evidence_assessment,

            "evidence": evidence
        }
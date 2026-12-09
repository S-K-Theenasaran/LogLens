from datetime import datetime, timezone


class ReportComposer:

    # ==========================================
    # PREPARE ORIGINAL LOG RECORDS
    # ==========================================

    @staticmethod
    def prepare_logs(context):

        relevant_logs = []
        seen_logs = set()

        evidence_groups = [
            (
                "direct_error_logs",
                "DIRECTLY_LINKED"
            ),
            (
                "matching_error_logs",
                "MATCHING_ERROR"
            ),
            (
                "related_service_logs",
                "RELATED_SERVICE"
            ),
            (
                "cross_service_logs",
                "POSSIBLY_RELATED"
            )
        ]

        for field, relationship in evidence_groups:

            for log in context.get(field, []):

                log_id = log.get("log_id")

                message = (
                    log.get("message")
                    or log.get("raw_log")
                    or ""
                )

                timestamp = log.get("timestamp")

                service = (
                    log.get("service")
                    or log.get("component")
                    or context.get("affected_service")
                    or "Unknown"
                )

                if log_id is not None:

                    unique_key = ("id", log_id)

                else:

                    unique_key = (
                        timestamp,
                        service,
                        message
                    )

                if unique_key in seen_logs:
                    continue

                seen_logs.add(unique_key)

                is_primary = relationship in {
                    "DIRECTLY_LINKED",
                    "MATCHING_ERROR"
                }

                relevant_logs.append({

                    "log_id": log_id,

                    "timestamp": timestamp,

                    "service": service,

                    "level": log.get(
                        "level", "UNKNOWN"
                    ),

                    "message": message,

                    "raw_log": log.get("raw_log"),

                    "exception_type": log.get(
                        "exception_type"
                    ),

                    "error_code": log.get(
                        "error_code"
                    ),

                    "programming_language": log.get(
                        "programming_language"
                    ),

                    "source_file": log.get(
                        "source_file"
                    ),

                    "line": log.get(
                        "source_line",
                        log.get("line")
                    ),

                    "column": log.get(
                        "source_column",
                        log.get("column")
                    ),

                    "stack_trace": log.get(
                        "stack_trace"
                    ),

                    "relationship": relationship,

                    "is_primary": is_primary,

                    "causal_relationship_confirmed": False
                })

        relevant_logs.sort(
            key=lambda log: (
                str(log.get("timestamp") or ""),
                log.get("log_id") or 0
            )
        )

        return relevant_logs

    # ==========================================
    # SEPARATE PRIMARY AND RELATED LOGS
    # ==========================================

    @staticmethod
    def separate_logs(relevant_logs):

        primary_logs = [
            log
            for log in relevant_logs
            if log["is_primary"]
        ]

        related_logs = [
            log
            for log in relevant_logs
            if log["relationship"] == "RELATED_SERVICE"
        ]

        cross_service_logs = [
            log
            for log in relevant_logs
            if log["relationship"] == "POSSIBLY_RELATED"
        ]

        return {

            "primary_logs": primary_logs,

            "related_logs": related_logs,

            "cross_service_logs": cross_service_logs
        }

    # ==========================================
    # PREPARE DESCRIPTIVE RESOLUTION
    # ==========================================

    @staticmethod
    def prepare_resolution(report):

        actions = []

        for index, step in enumerate(
            report.get("resolution_steps", []),
            start=1
        ):

            actions.append({

                "number": index,

                "action": step.get(
                    "step", ""
                ),

                "explanation": step.get(
                    "explanation", ""
                ),

                "command": step.get(
                    "command", ""
                ),

                "expected_result": step.get(
                    "expected_result", ""
                ),

                "next_action": step.get(
                    "next_action", ""
                ),

                "precautions": step.get(
                    "precautions", ""
                ),

                "warnings": [],

                "advisories": [],

                "requires_human_approval": True,

                "execution_authorized": False,

                "review_status": "PENDING_REVIEW"
            })

        return actions

    # ==========================================
    # PREPARE INCIDENT TIMELINE
    # ==========================================

    @staticmethod
    def prepare_timeline(relevant_logs):

        return [

            {

                "timestamp": log["timestamp"],

                "service": log["service"],

                "level": log["level"],

                "description": log["message"],

                "log_id": log["log_id"],

                "relationship": log["relationship"],

                "is_primary": log["is_primary"],

                "causal_relationship_confirmed": False
            }

            for log in relevant_logs
        ]

    # ==========================================
    # COMPOSE CUSTOMER INCIDENT REPORT
    # ==========================================

    def compose(self, context, ai_report):

        incident_id = context.get("incident_id")

        affected_service = context.get(
            "affected_service", "Unknown"
        )

        severity = str(
            context.get("severity", "UNKNOWN")
        ).upper()

        primary_error = (
            context.get("primary_error")
            or context.get("description")
            or "Unknown error"
        )

        # Retrieve all original local evidence.

        relevant_logs = self.prepare_logs(context)

        separated_logs = self.separate_logs(
            relevant_logs
        )

        primary_logs = separated_logs[
            "primary_logs"
        ]

        related_logs = separated_logs[
            "related_logs"
        ]

        cross_service_logs = separated_logs[
            "cross_service_logs"
        ]

        timeline = self.prepare_timeline(
            relevant_logs
        )

        ai_available = (
            ai_report.get("status") == "SUCCESS"
        )

        possibly_related_services = sorted({

            log["service"]

            for log in cross_service_logs

            if log["service"] != affected_service
        })

        # ======================================
        # AI SUMMARY AVAILABLE
        # ======================================

        if ai_available:

            title = ai_report.get(
                "title"
            )

            error_summary = ai_report.get(
                "summary"
            )

            error_explanation = ai_report.get(
                "problem_explanation"
            )

            recommended_actions = (
                self.prepare_resolution(ai_report)
            )

            verification_steps = ai_report.get(
                "verification_steps", []
            )

            impact = ai_report.get(
                "impact"
            )

            exact_error = primary_error

            probable_causes = ai_report.get(
                "probable_causes", []
            )

            prevention = ai_report.get(
                "prevention", []
            )

            confidence = ai_report.get(
                "confidence", "UNKNOWN"
            )

            report_status = "PENDING_REVIEW"

        # ======================================
        # AI SUMMARY NOT YET AVAILABLE
        # ======================================

        else:

            title = (
                f"{affected_service} Incident Detected"
            )

            error_summary = primary_error

            error_explanation = (
                "A detailed explanation is pending. "
                "The original error logs are available."
            )

            recommended_actions = []

            verification_steps = []

            impact = (
                "The full impact has not yet been assessed."
            )

            exact_error = primary_error

            probable_causes = []

            prevention = []

            confidence = "UNKNOWN"

            report_status = "SUMMARY_PENDING"

        # ======================================
        # MISSING TECHNICAL INFORMATION
        # ======================================

        missing_information = list(dict.fromkeys(

            (
                context.get("missing_evidence")
                or []
            )

            + (
                ai_report.get("missing_information")
                or []
            )
        ))

        # ======================================
        # FINAL CUSTOMER REPORT
        # ======================================

        return {

            "incident_id": incident_id,

            "title": title,

            "severity": severity,

            "affected_service": affected_service,

            "affected_applications": [
                affected_service
            ],

            "possibly_related_applications": (
                possibly_related_services
            ),

            "first_seen": context.get(
                "first_seen"
            ),

            "last_seen": context.get(
                "last_seen"
            ),

            "occurrence_count": context.get(
                "occurrence_count", 0
            ),

            # Primary error information

            "primary_error": primary_error,

            "exact_error": exact_error,

            "primary_error_logs": primary_logs,

            "primary_log_count": len(
                primary_logs
            ),

            # Other potentially related errors

            "related_error_logs": related_logs,

            "related_log_count": len(
                related_logs
            ),

            "cross_service_logs": cross_service_logs,

            "cross_service_log_count": len(
                cross_service_logs
            ),

            # Combined evidence for compatibility

            "relevant_logs": relevant_logs,

            "relevant_log_count": len(
                relevant_logs
            ),

            "timeline": timeline,

            # Descriptive incident explanation

            "error_summary": error_summary,

            "error_explanation": error_explanation,

            "impact": impact,

            "probable_causes": probable_causes,

            # Recommended resolution

            "recommended_actions": recommended_actions,

            "verification_steps": verification_steps,

            "prevention": prevention,

            "missing_information": missing_information,

            # Internal reporting metadata

            "confidence": confidence,

            "report_status": report_status,

            "ai_summary_available": ai_available,

            "failure_reason": ai_report.get(
                "failure_reason"
            ),

            "provider": ai_report.get(
                "provider"
            ),

            "model": ai_report.get(
                "model"
            ),

            "root_cause_confirmed": False,

            "correlation_confirmed": False,

            "requires_human_approval": True,

            "execution_authorized": False,

            "solution_verified": False,

            "generated_at": datetime.now(
                timezone.utc
            ).isoformat()
        }
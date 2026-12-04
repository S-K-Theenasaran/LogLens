from loglens.agents.evidence_sanitizer import sanitize_value


MAX_MESSAGE_LENGTH = 4000
MAX_STACK_TRACE_LENGTH = 6000


def limit_text(value, maximum_length):

    if value is None:
        return None

    return str(value)[:maximum_length]


def prepare_diagnostic_evidence(detection):

    if detection.get("status") != "SUCCESS":

        raise ValueError(
            "Valid detection evidence is required."
        )

    technical = detection.get(
        "technical_error", {}
    )

    assessment = detection.get(
        "evidence_assessment", {}
    )

    # Explicitly select permitted evidence fields.

    payload = {
        "affected_service": detection.get(
            "affected_service"
        ),

        "event_type": detection.get(
            "event_type"
        ),

        "severity": detection.get(
            "severity"
        ),

        "occurrence_count": detection.get(
            "occurrence_count"
        ),

        "technical_error": {
            "exception_type": technical.get(
                "exception_type"
            ),

            "error_code": technical.get(
                "error_code"
            ),

            "programming_language": technical.get(
                "programming_language"
            ),

            "source_line": technical.get(
                "source_line"
            ),

            "source_column": technical.get(
                "source_column"
            ),

            "message": technical.get(
                "message"
            ) or detection.get("description"),

            "stack_trace": technical.get(
                "stack_trace"
            ),

            "has_stack_trace": technical.get(
                "has_stack_trace", False
            )
        },

        "evidence_assessment": {
            "evidence_quality": assessment.get(
                "evidence_quality"
            ),

            "linked_original_logs": assessment.get(
                "linked_original_logs", 0
            ),

            "missing_fields": assessment.get(
                "missing_fields", []
            )
        }
    }

    # Sanitize before truncating to avoid cutting
    # sensitive values before redaction.

    payload = sanitize_value(payload)

    technical_payload = payload["technical_error"]

    technical_payload["message"] = limit_text(
        technical_payload["message"],
        MAX_MESSAGE_LENGTH
    )

    technical_payload["stack_trace"] = limit_text(
        technical_payload["stack_trace"],
        MAX_STACK_TRACE_LENGTH
    )

    return payload
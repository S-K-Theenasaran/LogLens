import re

from loglens.agents.ai_diagnostic import (
    generate_ai_diagnosis,
    is_external_ai_enabled
)


class DiagnosticAgent:

    # ==========================================
    # IDENTIFY MISSING PYTHON MODULE
    # ==========================================

    def extract_missing_module(self, message):

        match = re.search(
            r"No module named\s+['\"]?([\w.]+)['\"]?",
            str(message),
            re.IGNORECASE
        )

        if match:
            return match.group(1)

        return None

    # ==========================================
    # BUILD LOCAL DIAGNOSIS
    # ==========================================

    def diagnose_locally(self, detection):

        technical = detection.get(
            "technical_error", {}
        )

        assessment = detection.get(
            "evidence_assessment", {}
        )

        exception_type = technical.get(
            "exception_type"
        )

        error_code = technical.get(
            "error_code"
        )

        language = technical.get(
            "programming_language"
        ) or "Unknown"

        message = (
            technical.get("message")
            or detection.get("description")
            or "Unknown error"
        )

        service = detection.get(
            "affected_service", "Unknown"
        )

        source_file = technical.get(
            "source_file"
        )

        source_line = technical.get(
            "source_line"
        )

        probable_causes = []

        supporting_evidence = []

        investigation_required = []

        confidence = "LOW"

        if exception_type:

            supporting_evidence.append(
                f"Detected exception: {exception_type}"
            )

        if error_code:

            supporting_evidence.append(
                f"Detected error code: {error_code}"
            )

        if language != "Unknown":

            supporting_evidence.append(
                f"Detected language: {language}"
            )

        if source_file:

            location = source_file

            if source_line is not None:
                location += f":{source_line}"

            supporting_evidence.append(
                f"Recorded source location: {location}"
            )

        supporting_evidence.append(
            f"Recorded occurrences: "
            f"{detection.get('occurrence_count', 0)}"
        )

        supporting_evidence.append(
            f"Linked original logs: "
            f"{assessment.get('linked_original_logs', 0)}"
        )

        # ==========================================
        # MISSING PYTHON DEPENDENCY
        # ==========================================

        if exception_type == "ModuleNotFoundError":

            module = self.extract_missing_module(
                message
            )

            if module:

                problem = (
                    f"Python cannot import module '{module}'"
                )

                explanation = (
                    f"The Python interpreter running "
                    f"{service} could not locate the "
                    f"required module '{module}'."
                )

                probable_causes = [
                    (
                        f"Module '{module}' may not be "
                        "installed in the active environment."
                    ),
                    (
                        "The application may be running "
                        "under an incorrect Python interpreter."
                    ),
                    (
                        "The required dependency may be "
                        "missing from the application's "
                        "dependency configuration."
                    ),
                    (
                        "The module name or Python import "
                        "path may be incorrect."
                    )
                ]

                investigation_required = [
                    "Identify the Python interpreter used by the service.",
                    "Inspect the installed dependencies.",
                    "Review the application dependency configuration.",
                    "Confirm the module name and import path."
                ]

                impact = (
                    "Application functionality depending "
                    f"on '{module}' may fail to execute."
                )

                confidence = "MEDIUM"

            else:

                problem = "Python module import failure"

                explanation = (
                    "Python reported a missing module, "
                    "but its name could not be extracted."
                )

                impact = (
                    "Affected Python functionality "
                    "may fail to execute."
                )

                investigation_required = [
                    "Retrieve the complete exception message.",
                    "Inspect the Python environment."
                ]

        # ==========================================
        # TYPE ERROR
        # ==========================================

        elif exception_type == "TypeError":

            problem = "Invalid type or operation"

            explanation = (
                f"The {service} service reported a "
                "TypeError. The supplied evidence does "
                "not identify the exact expression "
                "or incompatible value."
            )

            probable_causes = [
                "An incompatible argument or value type.",
                "An unsupported operation on a value.",
                "An unexpected input or missing value."
            ]

            investigation_required = [
                "Identify the programming language.",
                "Retrieve the complete stack trace.",
                "Inspect the affected function and its arguments.",
                "Check the expected and actual data types."
            ]

            impact = (
                "The affected operation may fail "
                "before completing successfully."
            )

            confidence = "LOW"

        # ==========================================
        # NETWORK CONNECTION REFUSED
        # ==========================================

        elif error_code == "ECONNREFUSED":

            problem = "Network connection refused"

            explanation = (
                f"The {service} service attempted "
                "to establish a network connection "
                "that was refused."
            )

            probable_causes = [
                "The destination service is not listening.",
                "The configured host or port is incorrect.",
                "A network or firewall policy rejected the connection."
            ]

            investigation_required = [
                "Verify the configured destination.",
                "Check whether the destination service is running.",
                "Verify the listening port and network access."
            ]

            impact = (
                "Operations requiring the affected "
                "connection may fail."
            )

            confidence = "MEDIUM"

        # ==========================================
        # STORAGE CAPACITY FAILURE
        # ==========================================

        elif error_code == "ENOSPC":

            problem = "Storage allocation failure"

            explanation = (
                f"The {service} service reported "
                "that storage allocation could not "
                "be completed."
            )

            probable_causes = [
                "The target filesystem may be full.",
                "Available filesystem inodes may be exhausted.",
                "Another storage allocation limit may have been reached."
            ]

            investigation_required = [
                "Identify the affected filesystem or volume.",
                "Check available disk space.",
                "Check filesystem allocation limits."
            ]

            impact = (
                "File writes, logging or other "
                "storage-dependent operations may fail."
            )

            confidence = "MEDIUM"

        # ==========================================
        # UNKNOWN OR UNSUPPORTED ERROR
        # ==========================================

        else:

            problem = (
                exception_type
                or error_code
                or "Technical failure requiring investigation"
            )

            explanation = (
                f"A technical failure was recorded "
                f"in {service}. The available evidence "
                "does not establish its exact cause."
            )

            impact = (
                "The effect on application functionality "
                "requires further investigation."
            )

            investigation_required = [
                "Inspect the complete original error.",
                "Identify the application environment.",
                "Collect relevant stack traces.",
                "Review recent application changes."
            ]

        return {
            "problem": problem,
            "explanation": explanation,
            "probable_causes": probable_causes,
            "supporting_evidence": supporting_evidence,
            "impact": impact,
            "investigation_required": investigation_required,
            "confidence": confidence,
            "root_cause_confirmed": False
        }

    # ==========================================
    # EXECUTE DIAGNOSTIC AGENT
    # ==========================================

    def run(self, detection):

        if detection.get("status") != "SUCCESS":

            return {
                "agent": "DiagnosticAgent",
                "status": "SKIPPED",
                "incident_id": detection.get(
                    "incident_id"
                ),
                "message": (
                    "Valid detection evidence is required."
                )
            }

        diagnosis = None

        diagnosis_mode = "LOCAL"

        fallback_reason = None

        # Attempt AI reasoning only when
        # external processing is enabled.

        if is_external_ai_enabled():

            diagnosis = generate_ai_diagnosis(
                detection
            )

            if diagnosis is not None:

                diagnosis_mode = "AI"

            else:

                fallback_reason = (
                    "AI diagnosis unavailable"
                )

        else:

            fallback_reason = (
                "External AI processing disabled"
            )

        # Automatically fall back to local diagnosis.

        if diagnosis is None:

            diagnosis = self.diagnose_locally(
                detection
            )

        return {
            "agent": "DiagnosticAgent",

            "status": "SUCCESS",

            "diagnosis_mode": diagnosis_mode,

            "fallback_reason": fallback_reason,

            "incident_id": detection.get(
                "incident_id"
            ),

            "affected_service": detection.get(
                "affected_service"
            ),

            "severity": detection.get(
                "severity"
            ),

            "error_fingerprint": detection.get(
                "error_fingerprint"
            ),

            "diagnosis": diagnosis
        }
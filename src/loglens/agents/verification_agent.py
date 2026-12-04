import re

from loglens.agents.ai_solution import validate_solution


class VerificationAgent:

    # ==========================================
    # POTENTIALLY DANGEROUS COMMAND PATTERNS
    # ==========================================

    DANGEROUS_PATTERNS = [

        (
            r"\brm\b.*\s-[a-z]*[rf]",
            "Potentially destructive file removal."
        ),

        (
            r"\b(?:remove-item|del|rmdir)\b",
            "Potentially destructive file operation."
        ),

        (
            r"\b(?:drop|truncate)\s+(?:database|table)\b",
            "Potentially destructive database operation."
        ),

        (
            r"\bdelete\s+from\b",
            "Potential database record deletion."
        ),

        (
            r"\b(?:mkfs|diskpart|format)\b",
            "Potentially destructive storage operation."
        ),

        (
            r"\bchmod\s+777\b",
            "Potentially unsafe permission modification."
        ),

        (
            r"\b(?:shutdown|reboot|restart-computer)\b",
            "Potential service interruption."
        ),

        (
            r"\bufw\s+disable\b",
            "Potential firewall protection removal."
        ),

        (
            r"\bset-mppreference\b",
            "Potential security configuration modification."
        ),

        (
            r"\binvoke-expression\b|\biex\b",
            "Potential execution of untrusted code."
        ),

        (
            r"\b(?:curl|wget)\b.*\|\s*(?:bash|sh|powershell)",
            "Potential execution of downloaded code."
        )
    ]

    # ==========================================
    # REVIEW COMMANDS
    # ==========================================

    def review_commands(self, commands):

        reviewed_commands = []

        for item in commands:

            command = item.get("command", "")

            command_type = item.get(
                "type", "UNKNOWN"
            )

            warnings = []

            for pattern, warning in self.DANGEROUS_PATTERNS:

                if re.search(
                    pattern,
                    command,
                    re.IGNORECASE | re.DOTALL
                ):

                    warnings.append(warning)

            if warnings:

                review_status = "FLAGGED"

            else:

                review_status = "MANUAL_REVIEW_REQUIRED"

            reviewed_commands.append({
                "command": command,
                "type": command_type,
                "review_status": review_status,
                "warnings": warnings,
                "execution_authorized": False
            })

        return reviewed_commands

    # ==========================================
    # REVIEW TECHNICAL EVIDENCE
    # ==========================================

    def review_evidence(self, detection):

        assessment = detection.get(
            "evidence_assessment", {}
        )

        quality = assessment.get(
            "evidence_quality", "LIMITED"
        )

        missing_fields = assessment.get(
            "missing_fields", []
        )

        linked_logs = assessment.get(
            "linked_original_logs", 0
        )

        return {
            "evidence_quality": quality,
            "linked_original_logs": linked_logs,
            "missing_fields": missing_fields
        }

    # ==========================================
    # VERIFY AGENT RESULTS
    # ==========================================

    def run(
        self,
        detection,
        diagnosis,
        solution
    ):

        results = [
            detection,
            diagnosis,
            solution
        ]

        if any(
            result.get("status") != "SUCCESS"
            for result in results
        ):

            return {
                "agent": "VerificationAgent",
                "status": "SKIPPED",
                "message": (
                    "Successful detection, diagnosis "
                    "and solution results are required."
                )
            }

        incident_ids = {
            result.get("incident_id")
            for result in results
        }

        if len(incident_ids) != 1 or None in incident_ids:

            return {
                "agent": "VerificationAgent",
                "status": "SKIPPED",
                "message": "Incident identities do not match."
            }

        findings = diagnosis.get(
            "diagnosis", {}
        )

        proposed_solution = solution.get(
            "solution", {}
        )

        issues = []

        warnings = []

        checks = {}

        # ==========================================
        # CHECK SOLUTION STRUCTURE
        # ==========================================

        try:

            validate_solution(
                proposed_solution.copy()
            )

            checks["solution_structure"] = True

        except (ValueError, TypeError):

            checks["solution_structure"] = False

            return {
                "agent": "VerificationAgent",
                "status": "SUCCESS",
                "incident_id": detection.get("incident_id"),
                "review_status": "REJECTED",
                "issues": ["Invalid solution structure."],
                "solution_verified": False,
                "execution_authorized": False
            }

        # ==========================================
        # CHECK INCIDENT IDENTITY
        # ==========================================

        checks["incident_identity"] = True

        service_match = all(
            result.get("affected_service")
            == detection.get("affected_service")
            for result in results
        )

        checks["affected_service_match"] = service_match

        if not service_match:

            issues.append(
                "Affected service identities do not match."
            )

        # ==========================================
        # REVIEW EVIDENCE
        # ==========================================

        evidence_review = self.review_evidence(
            detection
        )

        sufficient_evidence = (
            evidence_review["linked_original_logs"] > 0
            and evidence_review["evidence_quality"]
            == "SPECIFIC"
        )

        checks["specific_evidence_available"] = (
            sufficient_evidence
        )

        if not sufficient_evidence:

            warnings.append(
                "Additional technical evidence is required."
            )

        # ==========================================
        # REVIEW DIAGNOSTIC CONFIDENCE
        # ==========================================

        confidence = findings.get(
            "confidence", "LOW"
        )

        checks["diagnostic_confidence_acceptable"] = (
            confidence in {"MEDIUM", "HIGH"}
        )

        if confidence not in {"MEDIUM", "HIGH"}:

            warnings.append(
                "Diagnostic confidence is low or unknown."
            )

        if findings.get("root_cause_confirmed") is not False:

            issues.append(
                "Root cause confirmation is unsupported."
            )

        # ==========================================
        # REVIEW SOLUTION COMPLETENESS
        # ==========================================

        required_sections = [
            "diagnostic_steps",
            "recommended_fixes",
            "verification_steps",
            "precautions"
        ]

        complete = all(
            bool(proposed_solution.get(section))
            for section in required_sections
        )

        checks["solution_complete"] = complete

        if not complete:

            issues.append(
                "Required solution sections are incomplete."
            )

        # ==========================================
        # REVIEW HUMAN APPROVAL
        # ==========================================

        human_approval_required = (
            proposed_solution.get(
                "requires_human_approval"
            ) is True
        )

        checks["human_approval_required"] = (
            human_approval_required
        )

        if not human_approval_required:

            issues.append(
                "Human approval must be required."
            )

        # ==========================================
        # PREVENT FALSE VERIFICATION
        # ==========================================

        unverified_solution = (
            proposed_solution.get(
                "solution_verified"
            ) is False
        )

        checks["no_false_verification"] = (
            unverified_solution
        )

        if not unverified_solution:

            issues.append(
                "Solution was marked verified without "
                "execution evidence."
            )

        # ==========================================
        # REVIEW PROPOSED COMMANDS
        # ==========================================

        command_reviews = self.review_commands(
            proposed_solution.get("commands", [])
        )

        flagged_commands = [
            command
            for command in command_reviews
            if command["review_status"] == "FLAGGED"
        ]

        checks["no_known_dangerous_patterns"] = (
            len(flagged_commands) == 0
        )

        if flagged_commands:

            issues.append(
                "Potentially dangerous commands detected."
            )

        # ==========================================
        # DETERMINE REVIEW STATUS
        # ==========================================

        if issues:

            review_status = "REJECTED"

        elif warnings:

            review_status = "NEEDS_MORE_EVIDENCE"

        else:

            review_status = "READY_FOR_HUMAN_REVIEW"

        return {
            "agent": "VerificationAgent",

            "status": "SUCCESS",

            "incident_id": detection.get(
                "incident_id"
            ),

            "affected_service": detection.get(
                "affected_service"
            ),

            "severity": detection.get(
                "severity"
            ),

            "review_status": review_status,

            "diagnostic_confidence": confidence,

            "checks": checks,

            "evidence_review": evidence_review,

            "command_reviews": command_reviews,

            "issues": issues,

            "warnings": warnings,

            "flagged_command_count": len(
                flagged_commands
            ),

            "requires_human_approval": True,

            "execution_authorized": False,

            "solution_verified": False
        }
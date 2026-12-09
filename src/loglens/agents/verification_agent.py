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
    # ADDITIONAL TECHNICAL REPORT RISK PATTERNS
    # ==========================================

    REPORT_RISK_PATTERNS = [

        (
            r"\btaskkill\b",
            "Process termination requires approval."
        ),

        (
            r"\bkill\b|\bkillall\b|\bpkill\b",
            "Process termination requires approval."
        ),

        (
            r"\bstop-process\b",
            "Process termination requires approval."
        ),

        (
            r"\bsed\b.*\s-i",
            "Direct configuration file modification."
        ),

        (
            r"\bsystemctl\s+(restart|stop|reload|disable)\b",
            "Service modification requires approval."
        ),

        (
            r"\b(?:restart-service|stop-service)\b",
            "Service interruption requires approval."
        ),

        (
            r"\b(?:chmod|chown|icacls)\b",
            "Permission changes require approval."
        ),

        (
            r"\b(?:update|insert\s+into|alter\s+table)\b",
            "Database modification requires approval."
        ),

        (
            r"\bset\s+(?:global|persist)\b",
            "Database configuration modification."
        ),

        (
            r"\b(?:docker|kubectl)\s+(stop|restart|delete|rm)\b",
            "Container or workload modification."
        )
    ]

    # ==========================================
    # REVIEW ORIGINAL AGENT COMMANDS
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
    # REVIEW ORIGINAL TECHNICAL EVIDENCE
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
    # VERIFY ORIGINAL MULTI-AGENT RESULTS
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

                "message": (
                    "Incident identities do not match."
                )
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

                "incident_id": detection.get(
                    "incident_id"
                ),

                "review_status": "REJECTED",

                "issues": [
                    "Invalid solution structure."
                ],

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

    # ==========================================
    # REVIEW TECHNICAL REPORT COMMANDS
    # ==========================================

    def review_report_command(
        self,
        command,
        context
    ):

        warnings = []

        advisories = []

        command = str(command or "")

        if not command.strip():

            return {

                "review_status": "NO_COMMAND",

                "warnings": [],

                "advisories": [],

                "execution_authorized": False
            }

        patterns = (

            self.DANGEROUS_PATTERNS

            + self.REPORT_RISK_PATTERNS
        )

        for pattern, warning in patterns:

            if re.search(

                pattern,

                command,

                re.IGNORECASE | re.DOTALL
            ):

                warnings.append(warning)

        # ==========================================
        # OPERATING SYSTEM COMPATIBILITY
        # ==========================================

        environment = context.get(
            "environment_context"
        ) or {}

        operating_system = str(

            environment.get(
                "operating_system", ""
            )

        ).lower()

        windows_patterns = [

            r"\bget-nettcpconnection\b",

            r"\bget-process\b",

            r"\btasklist\b",

            r"\btaskkill\b",

            r"\bget-service\b",

            r"\btest-netconnection\b",

            r"\brestart-service\b",

            r"\bstop-process\b",

            r"\bpowershell\b"
        ]

        linux_patterns = [

            r"\bsystemctl\b",

            r"\bjournalctl\b",

            r"\bapt-get\b",

            r"\bsudo\b",

            r"\bchmod\b",

            r"\bchown\b",

            r"\bss\s+-",

            r"\bservice\s+\S+\s+restart\b"
        ]

        requires_windows = any(

            re.search(
                pattern,
                command,
                re.IGNORECASE
            )

            for pattern in windows_patterns
        )

        requires_linux = any(

            re.search(
                pattern,
                command,
                re.IGNORECASE
            )

            for pattern in linux_patterns
        )

        if "linux" in operating_system:

            if requires_windows:

                warnings.append(
                    "Windows-specific command "
                    "in a Linux environment."
                )

        elif "windows" in operating_system:

            if requires_linux:

                warnings.append(
                    "Linux-specific command "
                    "in a Windows environment."
                )

        else:

            if requires_windows or requires_linux:

                warnings.append(
                    "Confirm the operating system "
                    "before using this command."
                )

            else:

                advisories.append(
                    "Operating system is unconfirmed. "
                    "Confirm command compatibility "
                    "before running it."
                )

        # ==========================================
        # PYTHON ENVIRONMENT GUIDANCE
        # ==========================================

        if re.search(

            r"\bpython(?:3)?\s+-[cm]\b",

            command,

            re.IGNORECASE
        ):

            advisories.append(
                "Use the Python interpreter belonging "
                "to the affected application."
            )

        # ==========================================
        # PACKAGE INSTALLATION GUIDANCE
        # ==========================================

        if re.search(

            r"\bpip\s+install\b",

            command,

            re.IGNORECASE
        ):

            advisories.append(
                "Package installation requires approval. "
                "Confirm the application's required "
                "dependency versions first."
            )

        # Avoid unnecessary package manager upgrades.

        if re.search(

            r"\bpip\s+install\s+.*--upgrade\s+pip\b",

            command,

            re.IGNORECASE
        ):

            warnings.append(
                "Upgrading pip is not justified "
                "by the reported error."
            )

        # ==========================================
        # PLACEHOLDER DETECTION
        # ==========================================

        if re.search(

            r"/path/to/|YOUR_PATH|<[^>]+>",

            command,

            re.IGNORECASE
        ):

            warnings.append(
                "Command contains placeholders "
                "that must be resolved."
            )

        # ==========================================
        # CHAINED OPERATIONS
        # ==========================================

        if re.search(

            r"&&|\|\|",

            command
        ):

            advisories.append(
                "Review each chained operation "
                "independently before execution."
            )

        # ==========================================
        # FINAL COMMAND REVIEW
        # ==========================================

        return {

            "review_status": (

                "FLAGGED"

                if warnings

                else "MANUAL_REVIEW_REQUIRED"
            ),

            "warnings": list(
                dict.fromkeys(warnings)
            ),

            "advisories": list(
                dict.fromkeys(advisories)
            ),

            "execution_authorized": False
        }

    # ==========================================
    # COLLECT LOCAL EVIDENCE
    # ==========================================

    def build_report_evidence_text(
        self,
        context
    ):

        evidence = []

        def collect_values(value):

            if isinstance(value, dict):

                for item in value.values():

                    collect_values(item)

            elif isinstance(value, (list, tuple)):

                for item in value:

                    collect_values(item)

            elif value is not None:

                evidence.append(str(value))

        fields = [

            "affected_service",

            "description",

            "technical_details",

            "direct_error_logs",

            "related_service_logs",

            "cross_service_logs",

            "environment_context"
        ]

        for field in fields:

            collect_values(
                context.get(field)
            )

        return "\n".join(evidence)

    # ==========================================
    # CHECK UNSUPPORTED TECHNICAL REFERENCES
    # ==========================================

    def review_technical_references(
        self,
        text,
        evidence_text
    ):

        warnings = []

        patterns = [

            (
                r"(?<![\w:/])/(?:etc|var|opt|home|"
                r"usr|srv|tmp|app|data|root)"
                r"(?:/[\w.\-]+)+",

                "File path"
            ),

            (
                r"\b[A-Za-z]:\\"
                r"[^\"'\r\n<>|,;]+",

                "Windows file path"
            ),

            (
                r"\b[\w@.\-]+\.service\b",

                "Service name"
            ),

            (
                r"https?://[^\s\"'`<>]+",

                "Application endpoint"
            ),

            (
                r"(?<![\w/])/(?:health|healthz|"
                r"ready|readyz|api/health)\b",

                "Health-check endpoint"
            )
        ]

        for pattern, reference_type in patterns:

            matches = re.findall(

                pattern,

                text,

                re.IGNORECASE
            )

            for reference in matches:

                reference = reference.rstrip(
                    ".,;:)"
                )

                if (
                    reference.lower()

                    not in evidence_text.lower()
                ):

                    warnings.append(

                        f"{reference_type} is not "

                        f"confirmed by evidence: "

                        f"{reference}"
                    )

        return list(
            dict.fromkeys(warnings)
        )

    # ==========================================
    # VERIFY CUSTOMER INCIDENT REPORT
    # ==========================================

    def review_technical_report(
        self,
        context,
        report
    ):

        issues = []

        warnings = []

        advisories = []

        action_reviews = []

        # ==========================================
        # CHECK AI SUMMARY AVAILABILITY
        # ==========================================

        if not report.get("ai_summary_available"):

            return {

                "status": "SKIPPED",

                "review_status": "SUMMARY_PENDING",

                "issues": [],

                "warnings": [],

                "advisories": [],

                "action_reviews": [],

                "flagged_action_count": 0,

                "requires_human_approval": True,

                "execution_authorized": False,

                "solution_verified": False
            }

        # ==========================================
        # CHECK INCIDENT IDENTITY
        # ==========================================

        if (

            report.get("incident_id")

            != context.get("incident_id")
        ):

            issues.append(
                "Incident identity mismatch."
            )

        if (

            report.get("affected_service")

            != context.get("affected_service")
        ):

            issues.append(
                "Affected service mismatch."
            )

        if (

            str(report.get("severity", "")).upper()

            != str(context.get("severity", "")).upper()
        ):

            issues.append(
                "Incident severity mismatch."
            )

        # ==========================================
        # PREVENT UNSUPPORTED CONFIRMATION
        # ==========================================

        if report.get("root_cause_confirmed") is not False:

            issues.append(
                "Unsupported root cause confirmation."
            )

        # ==========================================
        # CHECK REQUIRED REPORT CONTENT
        # ==========================================

        if not report.get("relevant_logs"):

            issues.append(
                "Original supporting logs are missing."
            )

        if not report.get("error_summary"):

            issues.append(
                "Error summary is missing."
            )

        if not report.get("recommended_actions"):

            issues.append(
                "Recommended resolution is missing."
            )

        if not context.get("direct_error_logs"):

            warnings.append(
                "Evidence is temporally related rather "
                "than directly linked to this incident."
            )

        # ==========================================
        # BUILD EVIDENCE TEXT
        # ==========================================

        evidence_text = self.build_report_evidence_text(
            context
        )

        exact_error = str(

            report.get("exact_error", "")

        ).strip()

        if (

            exact_error

            and exact_error.lower()

            not in evidence_text.lower()
        ):

            warnings.append(
                "Exact error text could not be "
                "matched to collected evidence."
            )

        # ==========================================
        # REVIEW HUMAN-READABLE EXPLANATION
        # ==========================================

        narrative = "\n".join([

            str(report.get("title", "")),

            str(report.get("error_summary", "")),

            str(report.get("error_explanation", "")),

            str(report.get("impact", "")),

            *[

                str(item)

                for item in report.get(
                    "verification_steps", []
                )
            ],

            *[

                str(item)

                for item in report.get(
                    "probable_causes", []
                )
            ],

            *[

                str(item)

                for item in report.get(
                    "prevention", []
                )
            ]
        ])

        warnings.extend(

            self.review_technical_references(

                narrative,

                evidence_text
            )
        )

        # ==========================================
        # REVIEW EACH RECOMMENDED ACTION
        # ==========================================

        for action in report.get(
            "recommended_actions", []
        ):

            command = str(

                action.get("command") or ""
            )

            command_review = self.review_report_command(

                command,

                context
            )

            action_text = "\n".join([

                str(action.get("action", "")),

                str(action.get("explanation", "")),

                command,

                str(action.get("expected_result", "")),

                str(action.get("next_action", "")),

                str(action.get("precautions", ""))
            ])

            # Check invented file paths,
            # service names and endpoints.

            reference_warnings = (
                self.review_technical_references(

                    action_text,

                    evidence_text
                )
            )

            action_warnings = list(
                dict.fromkeys(

                    command_review["warnings"]

                    + reference_warnings
                )
            )

            action_advisories = list(
                dict.fromkeys(

                    command_review.get(
                        "advisories", []
                    )
                )
            )

            advisories.extend(
                action_advisories
            )

            flagged = bool(
                action_warnings
            )

            action_reviews.append({

                "number": action.get(
                    "number"
                ),

                "action": action.get(
                    "action"
                ),

                "command": command,

                "review_status": (

                    "FLAGGED"

                    if flagged

                    else "MANUAL_REVIEW_REQUIRED"
                ),

                "warnings": action_warnings,

                "advisories": action_advisories,

                "requires_human_approval": True,

                "execution_authorized": False
            })

        # ==========================================
        # IDENTIFY FLAGGED ACTIONS
        # ==========================================

        flagged_actions = [

            action

            for action in action_reviews

            if action["review_status"] == "FLAGGED"
        ]

        if flagged_actions:

            warnings.append(
                "One or more recommended actions "
                "require additional review."
            )

        # ==========================================
        # DETERMINE FINAL REVIEW STATUS
        # ==========================================

        if issues:

            review_status = "REJECTED"

        elif warnings:

            review_status = "NEEDS_MORE_EVIDENCE"

        else:

            review_status = "READY_FOR_HUMAN_REVIEW"

        # ==========================================
        # RETURN TECHNICAL REPORT VERIFICATION
        # ==========================================

        return {

            "agent": "VerificationAgent",

            "status": "SUCCESS",

            "incident_id": context.get(
                "incident_id"
            ),

            "affected_service": context.get(
                "affected_service"
            ),

            "severity": context.get(
                "severity"
            ),

            "review_status": review_status,

            "issues": issues,

            "warnings": list(
                dict.fromkeys(warnings)
            ),

            "advisories": list(
                dict.fromkeys(advisories)
            ),

            "action_reviews": action_reviews,

            "flagged_action_count": len(
                flagged_actions
            ),

            "requires_human_approval": True,

            "execution_authorized": False,

            "solution_verified": False
        }
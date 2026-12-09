
import logging
from copy import deepcopy

from loglens.agents.verification_agent import VerificationAgent
from loglens.agents.context_collector import ContextCollector

from loglens.reporting.groq_reporter import (
    generate_incident_report
)

from loglens.reporting.report_composer import ReportComposer

from loglens.reporting.report_storage import (
    initialize_report_database,
    generate_evidence_revision,
    save_technical_report,
    load_technical_report
)


logger = logging.getLogger(__name__)

ACCEPTED_ACTION_STATUS = "MANUAL_REVIEW_REQUIRED"


class ReportPipeline:

    def __init__(self):

        self.collector = ContextCollector()
        self.composer = ReportComposer()
        self.verifier = VerificationAgent()

        initialize_report_database()

    # ==========================================
    # REVIEW GENERATED REPORT
    # ==========================================

    def review_report(self, context, report):

        report = deepcopy(report)

        review = self.verifier.review_technical_report(
            context,
            report
        )

        report["verification_review"] = review
        report["report_status"] = review["review_status"]

        report["requires_human_approval"] = True
        report["execution_authorized"] = False
        report["solution_verified"] = False

        report["review_warnings"] = list(
            review.get("warnings", [])
        )

        report["review_advisories"] = list(
            review.get("advisories", [])
        )

        reviews = {
            item["number"]: item
            for item in review.get("action_reviews", [])
        }

        approved_actions = []
        withheld_count = 0

        for action in report.get("recommended_actions", []):

            action_review = reviews.get(
                action["number"], {}
            )

            action["review_status"] = action_review.get(
                "review_status",
                "PENDING_REVIEW"
            )

            action["warnings"] = action_review.get(
                "warnings", []
            )

            action["advisories"] = action_review.get(
                "advisories", []
            )

            action["execution_authorized"] = False
            action["requires_human_approval"] = True

            # Retain specific recommendations that
            # pass the existing verification checks.

            if (
                action["review_status"]
                == ACCEPTED_ACTION_STATUS
            ):

                approved_actions.append(action)

            else:

                withheld_count += 1

                report["review_warnings"].extend(
                    action["warnings"]
                )

        report["recommended_actions"] = approved_actions
        report["withheld_action_count"] = withheld_count

        # ======================================
        # REVIEW RECOVERY INSTRUCTIONS
        # ======================================

        evidence_text = (
            self.verifier.build_report_evidence_text(
                context
            )
        )

        reviewed_verification_steps = []

        for step in report.get("verification_steps", []):

            warnings = (
                self.verifier.review_technical_references(
                    step,
                    evidence_text
                )
            )

            if not warnings:

                reviewed_verification_steps.append(step)

            else:

                report["review_warnings"].extend(warnings)

        report["verification_steps"] = (
            reviewed_verification_steps
        )

        report["review_warnings"] = list(
            dict.fromkeys(
                report["review_warnings"]
            )
        )

        # ======================================
        # HANDLE REJECTED REPORTS
        # ======================================

        if report["report_status"] == "REJECTED":

            service = context.get(
                "affected_service",
                "Unknown application"
            )

            report["title"] = (
                f"{service} Incident Detected"
            )

            report["error_summary"] = (
                context.get("primary_error")
                or context.get("description")
                or "An incident has been detected."
            )

            report["error_explanation"] = (
                "The available investigation could "
                "not pass technical verification."
            )

            report["impact"] = (
                "The full impact has not been confirmed."
            )

            report["recommended_actions"] = []
            report["verification_steps"] = []
            report["prevention"] = []
            report["probable_causes"] = []

            report["ai_summary_available"] = False

            report["failure_reason"] = (
                "REPORT_VERIFICATION_REJECTED"
            )

        return report

    # ==========================================
    # CHECK USABLE RECOMMENDATIONS
    # ==========================================

    def has_usable_actions(self, report):

        return any(
            action.get("review_status")
            == ACCEPTED_ACTION_STATUS

            and str(
                action.get("action", "")
            ).strip()

            and str(
                action.get("explanation", "")
            ).strip()

            and action.get("action") != (
                "Confirm the required technical details"
            )

            for action in report.get(
                "recommended_actions", []
            )
        )

    # ==========================================
    # COMPARE INVESTIGATION QUALITY
    # ==========================================

    def report_quality(self, report):

        rejected = (
            report.get("report_status") == "REJECTED"
        )

        usable_actions = len(
            report.get("recommended_actions", [])
        )

        warnings = len(
            report.get("review_warnings", [])
        )

        withheld = report.get(
            "withheld_action_count", 0
        )

        return (
            int(not rejected),
            int(self.has_usable_actions(report)),
            usable_actions,
            -withheld,
            -warnings
        )

    # ==========================================
    # REMOVE UNSUPPORTED COMMANDS
    # ==========================================

    def review_without_unsupported_commands(
        self,
        context,
        original_report,
        reviewed_report
    ):

        if (
            reviewed_report.get("report_status")
            == "REJECTED"
        ):
            return reviewed_report

        candidate = deepcopy(original_report)

        action_reviews = {
            item["number"]: item

            for item in reviewed_report.get(
                "verification_review", {}
            ).get("action_reviews", [])
        }

        changed = False

        command_warning_prefixes = (
            "confirm the operating system before "
            "using this command",

            "command contains placeholders",

            "file path is not confirmed by evidence"
        )

        for action in candidate.get(
            "recommended_actions", []
        ):

            review = action_reviews.get(
                action["number"], {}
            )

            if (
                review.get("review_status")
                == ACCEPTED_ACTION_STATUS
            ):
                continue

            warnings = review.get("warnings", [])

            if not action.get("command"):
                continue

            if not warnings:
                continue

            # Only attempt command removal when
            # every warning concerns unsupported
            # command or environment details.

            command_related = all(

                str(warning).lower().startswith(
                    command_warning_prefixes
                )

                for warning in warnings
            )

            if not command_related:
                continue

            action["command"] = ""
            changed = True

        if not changed:
            return reviewed_report

        # Removing a command does not automatically
        # approve the remaining recommendation.
        # Run the complete verification again.

        candidate = self.review_report(
            context,
            candidate
        )

        if (
            self.report_quality(candidate)
            > self.report_quality(reviewed_report)
        ):

            return candidate

        return reviewed_report

    # ==========================================
    # BUILD SPECIFIC AI CORRECTION FEEDBACK
    # ==========================================

    def build_review_feedback(
        self,
        original_report,
        reviewed_report
    ):

        review = reviewed_report.get(
            "verification_review", {}
        )

        original_actions = {

            action["number"]: action

            for action in original_report.get(
                "recommended_actions", []
            )
        }

        flagged_actions = []

        for action_review in review.get(
            "action_reviews", []
        ):

            if (
                action_review.get("review_status")
                == ACCEPTED_ACTION_STATUS
            ):
                continue

            number = action_review.get("number")

            original_action = original_actions.get(
                number, {}
            )

            flagged_actions.append({

                "number": number,

                "original_action": original_action.get(
                    "action", ""
                ),

                "original_explanation": (
                    original_action.get(
                        "explanation", ""
                    )
                ),

                "original_command": (
                    original_action.get(
                        "command", ""
                    )
                ),

                "warnings": action_review.get(
                    "warnings", []
                ),

                "advisories": action_review.get(
                    "advisories", []
                )
            })

        return {

            "issues": review.get("issues", []),

            "warnings": reviewed_report.get(
                "review_warnings", []
            ),

            "advisories": review.get(
                "advisories", []
            ),

            "flagged_actions": flagged_actions,

            "revision_requirements": [

                "Preserve specific and evidence-supported "
                "troubleshooting instructions.",

                "Do not replace useful recommendations "
                "with generic instructions.",

                "If the operating system is unknown, "
                "leave environment-specific commands empty.",

                "If a command requires an unsupported "
                "file path or placeholder, remove that "
                "command and explain a specific alternative.",

                "Each resolution step must address a "
                "different part of the detected problem.",

                "Explain exactly what evidence or "
                "technical information must be obtained "
                "to distinguish possible root causes.",

                "Prioritize probable causes according to "
                "the supplied evidence. Do not invent "
                "a confirmed root cause.",

                "Explain the exact failed operation "
                "whenever the evidence identifies it.",

                "Preserve application-specific names, "
                "dependencies and error details that "
                "are supported by the evidence.",

                "Provide practical diagnostic instructions "
                "before suggesting configuration changes.",

                "Do not claim that any proposed solution "
                "has already been executed or verified."
            ]
        }

    # ==========================================
    # GENERATE COMPLETE INCIDENT REPORT
    # ==========================================

    def run(
        self,
        incident_id,
        environment_context=None,
        allow_ai=False,
        force_refresh=False
    ):

        try:

            # Collect actual incident evidence.

            context = self.collector.collect(
                incident_id
            )

            if context.get("status") != "SUCCESS":

                return {
                    "status": "FAILED",
                    "incident_id": incident_id,
                    "failure_reason": (
                        "CONTEXT_COLLECTION_FAILED"
                    )
                }

            if environment_context is not None:

                context["environment_context"] = (
                    environment_context
                )

            revision = generate_evidence_revision(
                context
            )

            existing_report = load_technical_report(
                incident_id,
                revision
            )

            # Reuse only useful completed reports.

            if existing_report is not None:

                if (

                    not force_refresh

                    and existing_report.get(
                        "ai_summary_available"
                    )

                    and existing_report.get(
                        "report_status"
                    ) != "REJECTED"

                    and self.has_usable_actions(
                        existing_report
                    )
                ):

                    return {

                        "status": "SUCCESS",
                        "source": "CACHE",
                        "incident_id": incident_id,
                        "evidence_revision": revision,
                        "report": existing_report
                    }

            # Preserve original local evidence.

            if existing_report is None:

                pending_report = self.composer.compose(

                    context,

                    {
                        "status": "UNAVAILABLE",
                        "failure_reason": (
                            "AI_SUMMARY_PENDING"
                        )
                    }
                )

                save_technical_report(
                    context,
                    pending_report
                )

            # Support local monitoring without AI.

            if not allow_ai:

                return {

                    "status": "PENDING",
                    "source": "LOCAL",
                    "incident_id": incident_id,
                    "evidence_revision": revision,

                    "report": load_technical_report(
                        incident_id,
                        revision
                    )
                }

            # Generate the original investigation.

            ai_report = generate_incident_report(
                context
            )

            if ai_report.get("status") != "SUCCESS":

                return {

                    "status": "PENDING",
                    "source": "LOCAL",
                    "incident_id": incident_id,
                    "evidence_revision": revision,

                    "failure_reason": ai_report.get(
                        "failure_reason",
                        "AI_UNAVAILABLE"
                    ),

                    "retry_after_seconds": ai_report.get(
                        "retry_after_seconds"
                    ),

                    "report": load_technical_report(
                        incident_id,
                        revision
                    )
                }

            # Compose and verify the report.

            original_report = self.composer.compose(
                context,
                ai_report
            )

            complete_report = self.review_report(
                context,
                original_report
            )

            # Try preserving useful explanations
            # without unsupported commands.

            complete_report = (
                self.review_without_unsupported_commands(
                    context,
                    original_report,
                    complete_report
                )
            )

            # ==================================
            # REQUEST AI CORRECTION
            # ==================================

            if (

                complete_report.get(
                    "withheld_action_count", 0
                ) > 0

                or complete_report.get(
                    "report_status"
                ) == "REJECTED"

                or complete_report.get(
                    "review_warnings"
                )

                or not self.has_usable_actions(
                    complete_report
                )
            ):

                logger.info(
                    "Requesting specific AI correction "
                    "for incident %s",
                    incident_id
                )

                feedback = self.build_review_feedback(
                    original_report,
                    complete_report
                )

                corrected_ai_report = (
                    generate_incident_report(

                        context,

                        review_feedback=feedback
                    )
                )

                if (
                    corrected_ai_report.get("status")
                    == "SUCCESS"
                ):

                    corrected_original = (
                        self.composer.compose(
                            context,
                            corrected_ai_report
                        )
                    )

                    corrected_report = (
                        self.review_report(
                            context,
                            corrected_original
                        )
                    )

                    corrected_report = (
                        self.review_without_unsupported_commands(
                            context,
                            corrected_original,
                            corrected_report
                        )
                    )

                    if (

                        self.report_quality(
                            corrected_report
                        )

                        > self.report_quality(
                            complete_report
                        )
                    ):

                        complete_report = corrected_report

                        logger.info(
                            "AI correction accepted "
                            "for incident %s",
                            incident_id
                        )

                elif corrected_ai_report.get(
                    "failure_reason"
                ) == "RATE_LIMIT_EXCEEDED":

                    return {

                        "status": "PENDING",
                        "source": "LOCAL",
                        "incident_id": incident_id,
                        "evidence_revision": revision,

                        "failure_reason": (
                            "RATE_LIMIT_EXCEEDED"
                        ),

                        "retry_after_seconds": (
                            corrected_ai_report.get(
                                "retry_after_seconds"
                            )
                        ),

                        "report": load_technical_report(
                            incident_id,
                            revision
                        )
                    }

            # ==================================
            # PREVENT UNUSABLE REPORTS
            # ==================================

            if (

                complete_report.get(
                    "report_status"
                ) == "REJECTED"

                or not self.has_usable_actions(
                    complete_report
                )
            ):

                logger.warning(
                    "No usable technical resolution "
                    "available for incident %s",
                    incident_id
                )

                return {

                    "status": "PENDING",
                    "source": "LOCAL",
                    "incident_id": incident_id,
                    "evidence_revision": revision,

                    "failure_reason": (
                        "REPORT_VERIFICATION_REJECTED"
                    ),

                    "report": load_technical_report(
                        incident_id,
                        revision
                    )
                }

            # ==================================
            # SAVE VERIFIED PROPOSED REPORT
            # ==================================

            save_technical_report(
                context,
                complete_report,
                replace_existing=True
            )

            stored_report = load_technical_report(
                incident_id,
                revision
            )

            return {

                "status": "SUCCESS",
                "source": "AI",
                "incident_id": incident_id,
                "evidence_revision": revision,
                "report": stored_report
            }

        except Exception as error:

            logger.exception(
                "Report pipeline failed for incident %s",
                incident_id
            )

            return {

                "status": "FAILED",
                "incident_id": incident_id,
                "failure_reason": type(error).__name__
            }

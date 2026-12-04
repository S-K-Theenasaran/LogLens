import logging
import sqlite3

from datetime import datetime, timezone
from time import perf_counter

from loglens.agents.detection_agent import DetectionAgent
from loglens.agents.diagnostic_agent import DiagnosticAgent
from loglens.agents.solution_agent import SolutionAgent
from loglens.agents.verification_agent import VerificationAgent

from loglens.agents.knowledge_base import (
    find_verified_solution
)


logger = logging.getLogger(__name__)


class MultiAgentOrchestrator:

    # ==========================================
    # INITIALIZE AGENTS
    # ==========================================

    def __init__(self):

        self.detection_agent = DetectionAgent()

        self.diagnostic_agent = DiagnosticAgent()

        self.solution_agent = SolutionAgent()

        self.verification_agent = VerificationAgent()

    # ==========================================
    # GENERATE UTC TIMESTAMP
    # ==========================================

    def current_timestamp(self):

        return datetime.now(
            timezone.utc
        ).isoformat()

    # ==========================================
    # RETRIEVE HISTORICAL SOLUTION
    # ==========================================

    def lookup_knowledge_base(
        self,
        detection,
        environment_context=None
    ):

        result = {
            "status": "SKIPPED",
            "matched": False,
            "record": None,
            "message": None
        }

        if environment_context is None:

            result["message"] = (
                "Environment information unavailable."
            )

            return result

        fingerprint = detection.get(
            "error_fingerprint"
        )

        affected_service = detection.get(
            "affected_service"
        )

        if not fingerprint or not affected_service:

            result["message"] = (
                "Error fingerprint or service unavailable."
            )

            return result

        try:

            record = find_verified_solution(
                fingerprint,
                affected_service,
                environment_context
            )

            if record is None:

                result["status"] = "NO_MATCH"

                result["message"] = (
                    "No matching verified historical solution."
                )

                return result

            result["status"] = "MATCH_FOUND"

            result["matched"] = True

            result["record"] = record

            result["message"] = (
                "A previously verified solution was found. "
                "Applicability to the current incident "
                "requires human review."
            )

            return result

        except ValueError:

            result["status"] = "INVALID_CONTEXT"

            result["message"] = (
                "Environment information or fingerprint "
                "is invalid."
            )

            return result

        except sqlite3.Error as error:

            logger.warning(
                "Knowledge base lookup failed: %s",
                type(error).__name__
            )

            result["status"] = "UNAVAILABLE"

            result["message"] = (
                "Knowledge base unavailable. "
                "Continuing with normal agent processing."
            )

            return result

    # ==========================================
    # EXECUTE COMPLETE AGENT WORKFLOW
    # ==========================================

    def run(
        self,
        incident_id,
        environment_context=None
    ):

        started_at = self.current_timestamp()

        start_time = perf_counter()

        completed_agents = []

        agent_results = {}

        current_agent = None

        knowledge_result = {
            "status": "NOT_CHECKED",
            "matched": False,
            "record": None,
            "message": None
        }

        # ==========================================
        # BUILD WORKFLOW RESULT
        # ==========================================

        def build_result(status, message=None):

            detection = agent_results.get(
                "detection", {}
            )

            diagnosis = agent_results.get(
                "diagnosis", {}
            )

            solution = agent_results.get(
                "solution", {}
            )

            verification = agent_results.get(
                "verification", {}
            )

            return {
                "orchestrator": "MultiAgentOrchestrator",

                "status": status,

                "incident_id": incident_id,

                "affected_service": detection.get(
                    "affected_service"
                ),

                "severity": detection.get(
                    "severity"
                ),

                "error_fingerprint": detection.get(
                    "error_fingerprint"
                ),

                "started_at": started_at,

                "completed_at": self.current_timestamp(),

                "execution_time_seconds": round(
                    perf_counter() - start_time,
                    4
                ),

                "completed_agents": completed_agents.copy(),

                "failed_agent": (
                    current_agent
                    if status in {
                        "FAILED",
                        "STOPPED"
                    }
                    else None
                ),

                "diagnosis_mode": diagnosis.get(
                    "diagnosis_mode"
                ),

                "solution_mode": solution.get(
                    "solution_mode"
                ),

                "review_status": verification.get(
                    "review_status"
                ),

                "knowledge_base_status": knowledge_result.get(
                    "status"
                ),

                "historical_solution_found": knowledge_result.get(
                    "matched", False
                ),

                "knowledge_base": knowledge_result.copy(),

                "requires_human_approval": True,

                "execution_authorized": False,

                "solution_verified": False,

                "message": message,

                "agent_results": agent_results.copy()
            }

        try:

            # ==========================================
            # AGENT 1: DETECTION
            # ==========================================

            current_agent = "DetectionAgent"

            detection = self.detection_agent.run(
                incident_id
            )

            agent_results["detection"] = detection

            if detection.get("status") != "SUCCESS":

                return build_result(
                    "STOPPED",
                    "Detection could not be completed."
                )

            completed_agents.append(
                current_agent
            )

            # ==========================================
            # KNOWLEDGE BASE RETRIEVAL
            # ==========================================

            current_agent = "KnowledgeBase"

            knowledge_result = self.lookup_knowledge_base(
                detection,
                environment_context
            )

            # Historical solutions remain separate
            # from the current diagnosis and solution.
            # They are references for human review.

            # ==========================================
            # AGENT 2: DIAGNOSIS
            # ==========================================

            current_agent = "DiagnosticAgent"

            diagnosis = self.diagnostic_agent.run(
                detection
            )

            agent_results["diagnosis"] = diagnosis

            if diagnosis.get("status") != "SUCCESS":

                return build_result(
                    "STOPPED",
                    "Diagnosis could not be completed."
                )

            completed_agents.append(
                current_agent
            )

            # ==========================================
            # AGENT 3: SOLUTION
            # ==========================================

            current_agent = "SolutionAgent"

            solution = self.solution_agent.run(
                detection,
                diagnosis
            )

            agent_results["solution"] = solution

            if solution.get("status") != "SUCCESS":

                return build_result(
                    "STOPPED",
                    "Solution generation could not be completed."
                )

            completed_agents.append(
                current_agent
            )

            # ==========================================
            # AGENT 4: VERIFICATION
            # ==========================================

            current_agent = "VerificationAgent"

            verification = self.verification_agent.run(
                detection,
                diagnosis,
                solution
            )

            agent_results["verification"] = verification

            if verification.get("status") != "SUCCESS":

                return build_result(
                    "STOPPED",
                    "Solution review could not be completed."
                )

            completed_agents.append(
                current_agent
            )

            review_status = verification.get(
                "review_status"
            )

            # ==========================================
            # FINAL WORKFLOW STATUS
            # ==========================================

            if review_status == "REJECTED":

                return build_result(
                    "REJECTED",
                    "The proposed solution failed review."
                )

            if review_status == "NEEDS_MORE_EVIDENCE":

                current_agent = None

                return build_result(
                    "NEEDS_MORE_EVIDENCE",
                    "Additional technical evidence is required."
                )

            if review_status != "READY_FOR_HUMAN_REVIEW":

                return build_result(
                    "STOPPED",
                    "Unknown verification review status."
                )

            current_agent = None

            if knowledge_result["matched"]:

                return build_result(
                    "SUCCESS",
                    "Technical report ready for human review. "
                    "A previously verified solution is available "
                    "as a historical reference."
                )

            return build_result(
                "SUCCESS",
                "Technical report ready for human review."
            )

        except Exception as error:

            logger.error(
                "Agent workflow failed at %s: %s",
                current_agent,
                type(error).__name__
            )

            return build_result(
                "FAILED",
                f"Unexpected failure in {current_agent}."
            )
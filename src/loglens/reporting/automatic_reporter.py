import logging
import os
import time

from loglens.reporting.report_pipeline import ReportPipeline
from loglens.reporting.report_queue import ReportQueue

from loglens.reporting.report_storage import (
    database_connection,
    generate_evidence_revision,
    load_technical_report
)

from loglens.reporting.groq_reporter import (
    is_reporting_enabled
)

from loglens.reporting.report_policy import (
    initialize_report_policy,
    evaluate_report_policy
)


logger = logging.getLogger(__name__)


MAX_GENERATION_ATTEMPTS = 5

BLOCKED_REASONS = {
    "API_KEY_MISSING",
    "API_AUTHENTICATION_FAILED",
    "INSUFFICIENT_BALANCE",
    "INSUFFICIENT_TECHNICAL_EVIDENCE",
    "REPORT_VERIFICATION_REJECTED"
}


class AutomaticReporter:

    def __init__(self):

        self.pipeline = ReportPipeline()
        self.queue = ReportQueue()

        initialize_report_policy()

        self.discovery_cursor = 0

    # ==========================================
    # LOAD INCIDENT METADATA
    # ==========================================

    def load_incident(self, incident_id):

        with database_connection() as connection:

            row = connection.execute("""
                SELECT
                    id,
                    component,
                    event_type,
                    severity

                FROM grouped_incidents

                WHERE id = ?
            """, (int(incident_id),)).fetchone()

        return dict(row) if row else None

    # ==========================================
    # DISCOVER INCIDENTS
    # ==========================================

    def discover_incidents(
        self,
        after_id=0,
        limit=100
    ):

        limit = max(1, min(int(limit), 500))

        with database_connection() as connection:

            rows = connection.execute("""
                SELECT id

                FROM grouped_incidents

                WHERE id > ?

                ORDER BY id DESC

                LIMIT ?
            """, (
                after_id,
                limit
            )).fetchall()

        return [
            int(row["id"])
            for row in rows
        ]

    # ==========================================
    # CHECK REPORTING POLICY
    # ==========================================

    def check_policy(self, incident_id):

        incident = self.load_incident(
            incident_id
        )

        if incident is None:

            return None

        return evaluate_report_policy(

            incident_id=incident_id,

            severity=incident["severity"],

            event_type=incident["event_type"]
        )

    # ==========================================
    # DEFER HISTORICAL REPORT JOBS
    # ==========================================

    def defer_historical_jobs(self, incident_id):

        with database_connection() as connection:

            cursor = connection.execute("""
                UPDATE report_jobs

                SET status = 'BLOCKED',

                    last_error = 'HISTORICAL_ON_DEMAND',

                    lease_token = NULL,

                    lease_until = NULL,

                    updated_at = ?

                WHERE incident_id = ?

                  AND status = 'PENDING'

            """, (
                time.time(),
                incident_id
            ))

            return cursor.rowcount

    # ==========================================
    # RECONCILE EXISTING QUEUE
    # ==========================================

    def reconcile_historical_jobs(self):

        with database_connection() as connection:

            rows = connection.execute("""
                SELECT DISTINCT incident_id

                FROM report_jobs

                WHERE status = 'PENDING'
            """).fetchall()

        deferred = 0

        for row in rows:

            incident_id = row["incident_id"]

            policy = self.check_policy(
                incident_id
            )

            if (
                policy is not None
                and not policy["allow_ai"]
            ):

                deferred += self.defer_historical_jobs(
                    incident_id
                )

        return deferred

    # ==========================================
    # RECONCILE COMPLETED REPORT JOBS
    # ==========================================

    def reconcile_completed_job(
        self,
        incident_id,
        revision
    ):

        with database_connection() as connection:

            connection.execute("""
                UPDATE report_jobs

                SET status = 'COMPLETED',

                    last_error = NULL,

                    lease_token = NULL,

                    lease_until = NULL,

                    updated_at = ?

                WHERE incident_id = ?

                  AND evidence_revision = ?

                  AND status IN (
                      'PENDING',
                      'BLOCKED'
                  )

            """, (
                time.time(),
                incident_id,
                revision
            ))

    # ==========================================
    # REACTIVATE POLICY-DEFERRED JOBS
    # ==========================================

    def reactivate_job(
        self,
        incident_id,
        revision
    ):

        now = time.time()

        with database_connection() as connection:

            connection.execute("""
                UPDATE report_jobs

                SET status = 'PENDING',

                    next_attempt_at = ?,

                    last_error = NULL,

                    lease_token = NULL,

                    lease_until = NULL,

                    updated_at = ?

                WHERE incident_id = ?

                  AND evidence_revision = ?

                  AND status = 'BLOCKED'

                  AND last_error =
                      'HISTORICAL_ON_DEMAND'

            """, (
                now,
                now,
                incident_id,
                revision
            ))

    # ==========================================
    # PREPARE INCIDENT REPORT
    # ==========================================

    def prepare_incident(self, incident_id):

        policy = self.check_policy(
            incident_id
        )

        if policy is None:

            return {
                "status": "FAILED",
                "incident_id": incident_id,
                "failure_reason": "INCIDENT_NOT_FOUND"
            }

        # Historical incidents remain accessible
        # without creating unnecessary AI jobs.

        if not policy["allow_ai"]:

            deferred = self.defer_historical_jobs(
                incident_id
            )

            return {
                "status": "HISTORICAL",

                "incident_id": incident_id,

                "policy": policy["policy"],

                "deferred_jobs": deferred
            }

        # Prepare local evidence for eligible incidents.

        result = self.pipeline.run(
            incident_id=incident_id,
            allow_ai=False
        )

        if result["status"] == "FAILED":

            return result

        revision = result["evidence_revision"]

        report = result.get("report")

        if report is None:

            return {
                "status": "FAILED",

                "incident_id": incident_id,

                "failure_reason": "REPORT_NOT_FOUND"
            }

        self.queue.supersede_old_jobs(
            incident_id,
            revision
        )

        # Reuse an existing generated report.

        if (
            report.get("ai_summary_available")
            and report.get("report_status") != "REJECTED"
        ):

            self.reconcile_completed_job(
                incident_id,
                revision
            )

            return {
                "status": "CACHED",

                "incident_id": incident_id,

                "evidence_revision": revision,

                "title": report["title"]
            }

        # An old incident can become eligible
        # again when new activity is recorded.

        self.reactivate_job(
            incident_id,
            revision
        )

        job = self.queue.enqueue(

            incident_id=incident_id,

            evidence_revision=revision,

            severity=report["severity"]
        )

        status_mapping = {
            "PENDING": "QUEUED",
            "PROCESSING": "PROCESSING",
            "BLOCKED": "BLOCKED",
            "COMPLETED": "COMPLETED",
            "SUPERSEDED": "SUPERSEDED"
        }

        return {
            "status": status_mapping.get(
                job["status"],
                "UNKNOWN"
            ),

            "incident_id": incident_id,

            "job_id": job["id"],

            "severity": report["severity"],

            "affected_service": report[
                "affected_service"
            ],

            "primary_log_count": report.get(
                "primary_log_count", 0
            ),

            "related_log_count": report.get(
                "related_log_count", 0
            ),

            "relevant_log_count": report.get(
                "relevant_log_count", 0
            ),

            "evidence_revision": revision,

            "failure_reason": job.get(
                "last_error"
            )
        }

    # ==========================================
    # DISCOVER AND PREPARE REPORTS
    # ==========================================

    def prepare_reports(self, batch_size=100):

        statistics = {
            "discovered": 0,
            "historical": 0,
            "queued": 0,
            "cached": 0,
            "processing": 0,
            "blocked": 0,
            "completed": 0,
            "superseded": 0,
            "failed": 0
        }

        incident_ids = self.discover_incidents(

            after_id=self.discovery_cursor,

            limit=batch_size
        )

        if not incident_ids:

            self.discovery_cursor = 0

            incident_ids = self.discover_incidents(
                after_id=0,
                limit=batch_size
            )

        for incident_id in incident_ids:

            statistics["discovered"] += 1

            try:

                result = self.prepare_incident(
                    incident_id
                )

                status = result["status"].lower()

                if status in statistics:

                    statistics[status] += 1

                else:

                    statistics["failed"] += 1

            except Exception as error:

                statistics["failed"] += 1

                logger.warning(
                    "Incident preparation failed: %s | %s",
                    incident_id,
                    type(error).__name__
                )

            self.discovery_cursor = incident_id

        return statistics

    # ==========================================
    # HANDLE GENERATION FAILURE
    # ==========================================

    def handle_failure(
        self,
        job,
        reason,
        retry_after_seconds=None
    ):

        job_id = job["id"]

        token = job["lease_token"]

        incident_id = job["incident_id"]

        attempts = job.get("attempts", 0)

        should_block = (
            reason in BLOCKED_REASONS
        )

        if reason not in {
            "RATE_LIMIT_EXCEEDED",
            "EXTERNAL_AI_DISABLED"
        }:

            if attempts >= MAX_GENERATION_ATTEMPTS:

                should_block = True

        if should_block:

            blocked = self.queue.mark_blocked(
                job_id,
                token,
                reason
            )

            return {
                "status": (
                    "BLOCKED"
                    if blocked
                    else "LEASE_LOST"
                ),

                "incident_id": incident_id,

                "reason": reason,

                "attempts": attempts
            }

        scheduled = self.queue.schedule_retry(

            job_id,

            token,

            reason,

            retry_after_seconds=retry_after_seconds
        )

        return {
            "status": (
                "RETRY_SCHEDULED"
                if scheduled
                else "LEASE_LOST"
            ),

            "incident_id": incident_id,

            "reason": reason,

            "attempts": attempts,

            "retry_after_seconds": (
                retry_after_seconds
            )
        }

    # ==========================================
    # PROCESS NEXT AI REPORT
    # ==========================================

    def process_next_job(self, allow_ai=False):

        if not allow_ai or not is_reporting_enabled():

            return {
                "status": "AI_DISABLED"
            }

        if not os.getenv("GROQ_API_KEY"):

            return {
                "status": "CONFIGURATION_REQUIRED",

                "reason": "API_KEY_MISSING"
            }

        # Remove ineligible historical jobs
        # from automatic processing.

        self.reconcile_historical_jobs()

        job = self.queue.claim_next_job()

        if job is None:

            return {
                "status": "NO_AVAILABLE_JOB"
            }

        job_id = job["id"]

        token = job["lease_token"]

        incident_id = job["incident_id"]

        revision = job["evidence_revision"]

        try:

            # Enforce the policy again immediately
            # before collecting external AI evidence.

            policy = self.check_policy(
                incident_id
            )

            if (
                policy is None
                or not policy["allow_ai"]
            ):

                blocked = self.queue.mark_blocked(

                    job_id,

                    token,

                    "HISTORICAL_ON_DEMAND"
                )

                return {
                    "status": (
                        "BLOCKED"
                        if blocked
                        else "LEASE_LOST"
                    ),

                    "incident_id": incident_id,

                    "reason": "HISTORICAL_ON_DEMAND"
                }

            context = self.pipeline.collector.collect(
                incident_id
            )

            if context.get("status") != "SUCCESS":

                return self.handle_failure(
                    job,
                    "CONTEXT_COLLECTION_FAILED"
                )

            current_revision = (
                generate_evidence_revision(context)
            )

            if current_revision != revision:

                superseded = self.queue.mark_superseded(
                    job_id,
                    token
                )

                if not superseded:

                    return {
                        "status": "LEASE_LOST",

                        "incident_id": incident_id
                    }

                self.prepare_incident(
                    incident_id
                )

                return {
                    "status": "SUPERSEDED",

                    "incident_id": incident_id
                }

            existing_report = load_technical_report(
                incident_id,
                revision
            )

            if existing_report:

                if (
                    existing_report.get(
                        "ai_summary_available"
                    )

                    and existing_report.get(
                        "report_status"
                    ) != "REJECTED"
                ):

                    completed = self.queue.mark_completed(
                        job_id,
                        token
                    )

                    return {
                        "status": (
                            "COMPLETED"
                            if completed
                            else "LEASE_LOST"
                        ),

                        "source": "CACHE",

                        "incident_id": incident_id,

                        "title": existing_report["title"]
                    }

            result = self.pipeline.run(

                incident_id=incident_id,

                allow_ai=True
            )

            generated_revision = result.get(
                "evidence_revision"
            )

            if (
                generated_revision is not None

                and generated_revision != revision
            ):

                superseded = self.queue.mark_superseded(
                    job_id,
                    token
                )

                return {
                    "status": (
                        "SUPERSEDED"
                        if superseded
                        else "LEASE_LOST"
                    ),

                    "incident_id": incident_id
                }

            if result["status"] == "SUCCESS":

                report = result.get("report")

                if (
                    not report

                    or not report.get(
                        "ai_summary_available"
                    )

                    or report.get(
                        "report_status"
                    ) == "REJECTED"
                ):

                    return self.handle_failure(

                        job,

                        "REPORT_VERIFICATION_REJECTED"
                    )

                completed = self.queue.mark_completed(
                    job_id,
                    token
                )

                if not completed:

                    return {
                        "status": "LEASE_LOST",

                        "incident_id": incident_id
                    }

                return {
                    "status": "COMPLETED",

                    "source": result.get(
                        "source", "AI"
                    ),

                    "incident_id": incident_id,

                    "title": report["title"],

                    "affected_service": report[
                        "affected_service"
                    ],

                    "severity": report["severity"],

                    "error_summary": report[
                        "error_summary"
                    ],

                    "primary_log_count": report.get(
                        "primary_log_count", 0
                    ),

                    "related_log_count": report.get(
                        "related_log_count", 0
                    ),

                    "resolution_count": len(
                        report.get(
                            "recommended_actions", []
                        )
                    ),

                    "report_status": report[
                        "report_status"
                    ]
                }

            return self.handle_failure(

                job,

                result.get("failure_reason")
                or "REPORT_GENERATION_FAILED",

                result.get("retry_after_seconds")
            )

        except Exception as error:

            logger.warning(
                "Automatic reporting failed: %s | %s",
                incident_id,
                type(error).__name__
            )

            return self.handle_failure(
                job,
                type(error).__name__
            )

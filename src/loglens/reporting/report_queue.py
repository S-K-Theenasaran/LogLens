import time
import uuid

from loglens.reporting.report_storage import (
    database_connection
)


MAX_RETRY_DELAY = 3600

DEFAULT_RATE_LIMIT_DELAY = 300

DEFAULT_LEASE_SECONDS = 180


class ReportQueue:

    def __init__(self, db_path=None):

        self.db_path = db_path

        self.initialize()

    # ==========================================
    # INITIALIZE PERSISTENT QUEUE
    # ==========================================

    def initialize(self):

        with database_connection(
            self.db_path
        ) as connection:

            connection.execute("""

                CREATE TABLE IF NOT EXISTS report_jobs (

                    id INTEGER PRIMARY KEY AUTOINCREMENT,

                    incident_id INTEGER NOT NULL,

                    evidence_revision TEXT NOT NULL,

                    severity TEXT NOT NULL,

                    status TEXT NOT NULL DEFAULT 'PENDING',

                    attempts INTEGER NOT NULL DEFAULT 0,

                    next_attempt_at REAL NOT NULL,

                    lease_until REAL,

                    lease_token TEXT,

                    last_error TEXT,

                    created_at REAL NOT NULL,

                    updated_at REAL NOT NULL,

                    UNIQUE (
                        incident_id,
                        evidence_revision
                    )
                )
            """)

            connection.execute("""

                CREATE INDEX IF NOT EXISTS
                    idx_report_jobs_pending

                ON report_jobs (
                    status,
                    next_attempt_at
                )
            """)

            connection.execute("""

                CREATE TABLE IF NOT EXISTS
                    report_queue_settings (

                    setting_key TEXT PRIMARY KEY,

                    setting_value REAL NOT NULL
                )
            """)

    # ==========================================
    # ADD REPORT JOB
    # ==========================================

    def enqueue(
        self,
        incident_id,
        evidence_revision,
        severity
    ):

        now = time.time()

        severity = str(severity).strip().upper()

        with database_connection(
            self.db_path
        ) as connection:

            connection.execute("""

                INSERT INTO report_jobs (

                    incident_id,
                    evidence_revision,
                    severity,
                    status,
                    next_attempt_at,
                    created_at,
                    updated_at
                )

                VALUES (?, ?, ?, 'PENDING', ?, ?, ?)

                ON CONFLICT (
                    incident_id,
                    evidence_revision
                )

                DO NOTHING

            """, (
                incident_id,
                evidence_revision,
                severity,
                now,
                now,
                now
            ))

            job = connection.execute("""

                SELECT *

                FROM report_jobs

                WHERE incident_id = ?

                AND evidence_revision = ?

            """, (
                incident_id,
                evidence_revision
            )).fetchone()

        return dict(job)

    # ==========================================
    # CLAIM NEXT AVAILABLE JOB
    # ==========================================

    def claim_next_job(
        self,
        lease_seconds=DEFAULT_LEASE_SECONDS
    ):

        now = time.time()

        token = uuid.uuid4().hex

        with database_connection(
            self.db_path
        ) as connection:

            connection.execute(
                "BEGIN IMMEDIATE"
            )

            # Recover abandoned jobs after a crash.

            connection.execute("""

                UPDATE report_jobs

                SET status = 'PENDING',

                    lease_token = NULL,

                    lease_until = NULL,

                    updated_at = ?

                WHERE status = 'PROCESSING'

                AND lease_until <= ?

            """, (now, now))

            # Respect the shared Groq cooldown.

            cooldown = connection.execute("""

                SELECT setting_value

                FROM report_queue_settings

                WHERE setting_key = 'groq_cooldown_until'

            """).fetchone()

            if (
                cooldown is not None
                and cooldown["setting_value"] > now
            ):

                return None

            # Allow only one active AI job.

            active = connection.execute("""

                SELECT id

                FROM report_jobs

                WHERE status = 'PROCESSING'

                LIMIT 1

            """).fetchone()

            if active is not None:

                return None

            job = connection.execute("""

                SELECT *

                FROM report_jobs

                WHERE status = 'PENDING'

                AND next_attempt_at <= ?

               ORDER BY

    CASE
        WHEN EXISTS (
            SELECT 1
            FROM grouped_incidents g
            WHERE g.id = report_jobs.incident_id
              AND datetime(g.last_seen) >=
                  datetime('now', '-1 hour')
        ) THEN 0
        ELSE 1
    END,

    CASE severity

        WHEN 'CRITICAL' THEN 1
        WHEN 'HIGH' THEN 2
        WHEN 'MEDIUM' THEN 3
        WHEN 'LOW' THEN 4
        ELSE 5

    END,

    (
        SELECT datetime(g.last_seen)
        FROM grouped_incidents g
        WHERE g.id = report_jobs.incident_id
    ) DESC,

    created_at ASC,
                    id ASC

                LIMIT 1

            """, (now,)).fetchone()

            if job is None:

                return None

            connection.execute("""

                UPDATE report_jobs

                SET status = 'PROCESSING',

                    attempts = attempts + 1,

                    lease_until = ?,

                    lease_token = ?,

                    updated_at = ?

                WHERE id = ?

            """, (
                now + lease_seconds,
                token,
                now,
                job["id"]
            ))

            claimed = connection.execute("""

                SELECT *

                FROM report_jobs

                WHERE id = ?

            """, (
                job["id"],
            )).fetchone()

        return dict(claimed)

    # ==========================================
    # MARK REPORT JOB COMPLETED
    # ==========================================

    def mark_completed(self, job_id, lease_token):

        now = time.time()

        with database_connection(
            self.db_path
        ) as connection:

            result = connection.execute("""

                UPDATE report_jobs

                SET status = 'COMPLETED',

                    last_error = NULL,

                    lease_until = NULL,

                    lease_token = NULL,

                    updated_at = ?

                WHERE id = ?

                AND status = 'PROCESSING'

                AND lease_token = ?

                AND lease_until > ?

            """, (
                now,
                job_id,
                lease_token,
                now
            ))

            return result.rowcount == 1

    # ==========================================
    # SCHEDULE RETRY
    # ==========================================

    def schedule_retry(
        self,
        job_id,
        lease_token,
        reason,
        retry_after_seconds=None
    ):

        now = time.time()

        with database_connection(
            self.db_path
        ) as connection:

            connection.execute(
                "BEGIN IMMEDIATE"
            )

            job = connection.execute("""

                SELECT *

                FROM report_jobs

                WHERE id = ?

                AND status = 'PROCESSING'

                AND lease_token = ?

                AND lease_until > ?

            """, (
                job_id,
                lease_token,
                now
            )).fetchone()

            if job is None:

                return False

            # Exponential retry delay.

            delay = min(
                MAX_RETRY_DELAY,
                60 * (
                    2 ** min(
                        max(job["attempts"] - 1, 0),
                        10
                    )
                )
            )

            if retry_after_seconds is not None:

                delay = max(
                    delay,
                    float(retry_after_seconds)
                )

            if reason == "RATE_LIMIT_EXCEEDED":

                delay = max(
                    delay,
                    DEFAULT_RATE_LIMIT_DELAY
                )

                # Pause all AI jobs, not just this one.

                connection.execute("""

                    INSERT INTO report_queue_settings (

                        setting_key,

                        setting_value
                    )

                    VALUES (
                        'groq_cooldown_until',
                        ?
                    )

                    ON CONFLICT(setting_key)

                    DO UPDATE SET

                        setting_value = MAX(

                            report_queue_settings
                                .setting_value,

                            excluded.setting_value
                        )

                """, (
                    now + delay,
                ))

            connection.execute("""

                UPDATE report_jobs

                SET status = 'PENDING',

                    next_attempt_at = ?,

                    last_error = ?,

                    lease_until = NULL,

                    lease_token = NULL,

                    updated_at = ?

                WHERE id = ?

                AND lease_token = ?

            """, (
                now + delay,
                str(reason),
                now,
                job_id,
                lease_token
            ))

        return True

    # ==========================================
    # BLOCK INVALID OR UNPROCESSABLE JOBS
    # ==========================================

    def mark_blocked(
        self,
        job_id,
        lease_token,
        reason
    ):

        now = time.time()

        with database_connection(
            self.db_path
        ) as connection:

            result = connection.execute("""

                UPDATE report_jobs

                SET status = 'BLOCKED',

                    last_error = ?,

                    lease_until = NULL,

                    lease_token = NULL,

                    updated_at = ?

                WHERE id = ?

                AND status = 'PROCESSING'

                AND lease_token = ?

                AND lease_until > ?

            """, (
                str(reason),
                now,
                job_id,
                lease_token,
                now
            ))

            return result.rowcount == 1

    # ==========================================
    # GET INDIVIDUAL JOB
    # ==========================================

    def get_job(self, job_id):

        with database_connection(
            self.db_path
        ) as connection:

            result = connection.execute("""

                SELECT *

                FROM report_jobs

                WHERE id = ?

            """, (
                job_id,
            )).fetchone()

        if result is None:

            return None

        return dict(result)

    # ==========================================
    # GET QUEUE STATUS
    # ==========================================

    def get_status(self):

        status = {

            "PENDING": 0,

            "PROCESSING": 0,

            "COMPLETED": 0,

            "BLOCKED": 0
        }

        with database_connection(
            self.db_path
        ) as connection:

            results = connection.execute("""

                SELECT status, COUNT(*) AS total

                FROM report_jobs

                GROUP BY status

            """).fetchall()

            for result in results:

                status[result["status"]] = (
                    result["total"]
                )

            cooldown = connection.execute("""

                SELECT setting_value

                FROM report_queue_settings

                WHERE setting_key = 'groq_cooldown_until'

            """).fetchone()

        remaining = 0

        if cooldown is not None:

            remaining = max(
                0,
                cooldown["setting_value"] - time.time()
            )

        status["groq_cooldown_seconds"] = (
            int(remaining)
        )

        return status
        # ==========================================
    # SUPERSEDE OUTDATED PENDING JOBS
    # ==========================================

    def supersede_old_jobs(
        self,
        incident_id,
        current_revision
    ):

        now = time.time()

        with database_connection(
            self.db_path
        ) as connection:

            result = connection.execute("""

                UPDATE report_jobs

                SET status = 'SUPERSEDED',

                    updated_at = ?,

                    last_error = 'NEW_EVIDENCE_AVAILABLE'

                WHERE incident_id = ?

                AND evidence_revision != ?

                AND status = 'PENDING'

            """, (
                now,
                incident_id,
                current_revision
            ))

            return result.rowcount

    # ==========================================
    # MARK CLAIMED JOB SUPERSEDED
    # ==========================================

    def mark_superseded(
        self,
        job_id,
        lease_token
    ):

        now = time.time()

        with database_connection(
            self.db_path
        ) as connection:

            result = connection.execute("""

                UPDATE report_jobs

                SET status = 'SUPERSEDED',

                    lease_token = NULL,

                    lease_until = NULL,

                    last_error = 'NEW_EVIDENCE_AVAILABLE',

                    updated_at = ?

                WHERE id = ?

                AND status = 'PROCESSING'

                AND lease_token = ?

                AND lease_until > ?

            """, (
                now,
                job_id,
                lease_token,
                now
            ))

            return result.rowcount == 1
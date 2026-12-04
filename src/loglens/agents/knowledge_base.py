import sqlite3
import json
import re
import hashlib

from contextlib import contextmanager
from datetime import datetime, timezone

from loglens.storage.database import DB_PATH


# ==========================================
# DATABASE CONNECTION MANAGEMENT
# ==========================================

@contextmanager
def get_connection():

    connection = sqlite3.connect(
        DB_PATH,
        timeout=30
    )

    try:

        yield connection

        connection.commit()

    except BaseException:

        connection.rollback()

        raise

    finally:

        connection.close()


# ==========================================
# INITIALIZE KNOWLEDGE BASE
# ==========================================

def initialize_knowledge_base():

    with get_connection() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS solution_knowledge_base (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                error_fingerprint TEXT NOT NULL,
                exception_type TEXT,
                error_code TEXT,
                programming_language TEXT,
                affected_service TEXT NOT NULL,
                environment_context TEXT NOT NULL,
                environment_key TEXT NOT NULL,
                source_incident_id INTEGER NOT NULL,
                problem TEXT NOT NULL,
                diagnosis TEXT NOT NULL,
                solution TEXT NOT NULL,
                verification_evidence TEXT NOT NULL,
                verified_by TEXT NOT NULL,
                verification_status TEXT NOT NULL
                    DEFAULT 'VERIFIED',
                verified_at TEXT NOT NULL,
                reuse_count INTEGER NOT NULL DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT DEFAULT CURRENT_TIMESTAMP,

                UNIQUE (
                    error_fingerprint,
                    affected_service,
                    environment_key
                )
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS
                idx_knowledge_fingerprint

            ON solution_knowledge_base (
                error_fingerprint,
                verification_status
            )
        """)

    print(
        "Solution knowledge base initialized successfully."
    )


# ==========================================
# VALIDATE ENVIRONMENT CONTEXT
# ==========================================

def validate_environment(environment_context):

    if not isinstance(environment_context, dict):

        raise ValueError(
            "Environment context must be a dictionary."
        )

    required_fields = [
        "application",
        "application_version",
        "operating_system",
        "runtime_version",
        "environment"
    ]

    normalized = {}

    for field in required_fields:

        value = environment_context.get(field)

        if not isinstance(value, str):

            raise ValueError(
                f"Missing environment field: {field}"
            )

        value = value.strip()

        if not value or value.lower() in {
            "unknown",
            "none",
            "n/a"
        }:

            raise ValueError(
                f"Invalid environment field: {field}"
            )

        normalized[field] = value

    return normalized


# ==========================================
# GENERATE ENVIRONMENT IDENTITY
# ==========================================

def generate_environment_key(environment_context):

    normalized = validate_environment(
        environment_context
    )

    serialized = json.dumps(
        normalized,
        sort_keys=True
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()


# ==========================================
# VALIDATE ERROR FINGERPRINT
# ==========================================

def validate_fingerprint(fingerprint):

    if not isinstance(fingerprint, str):

        raise ValueError(
            "Error fingerprint is required."
        )

    if not re.fullmatch(
        r"[a-fA-F0-9]{64}",
        fingerprint
    ):

        raise ValueError(
            "Invalid error fingerprint."
        )

    return fingerprint.lower()


# ==========================================
# SAVE HUMAN-CONFIRMED SOLUTION
# ==========================================

def save_verified_solution(
    workflow,
    environment_context,
    applied_solution,
    verification_evidence,
    verified_by,
    human_confirmed=False
):

    if human_confirmed is not True:

        raise ValueError(
            "Human confirmation is required."
        )

    if workflow.get("status") != "SUCCESS":

        raise ValueError(
            "Successful agent workflow required."
        )

    if workflow.get("review_status") != (
        "READY_FOR_HUMAN_REVIEW"
    ):

        raise ValueError(
            "The proposed solution did not pass review."
        )

    if (
        not isinstance(applied_solution, str)
        or not applied_solution.strip()
    ):

        raise ValueError(
            "Applied solution must be recorded."
        )

    if (
        not isinstance(verification_evidence, str)
        or not verification_evidence.strip()
    ):

        raise ValueError(
            "Verification evidence is required."
        )

    if (
        not isinstance(verified_by, str)
        or not verified_by.strip()
    ):

        raise ValueError(
            "Verifier identity is required."
        )

    fingerprint = validate_fingerprint(
        workflow.get("error_fingerprint")
    )

    environment_context = validate_environment(
        environment_context
    )

    environment_key = generate_environment_key(
        environment_context
    )

    agent_results = workflow.get(
        "agent_results", {}
    )

    detection = agent_results.get(
        "detection", {}
    )

    diagnosis = agent_results.get(
        "diagnosis", {}
    ).get(
        "diagnosis", {}
    )

    technical = detection.get(
        "technical_error", {}
    )

    affected_service = workflow.get(
        "affected_service"
    )

    if not affected_service:

        raise ValueError(
            "Affected service is required."
        )

    verified_at = datetime.now(
        timezone.utc
    ).isoformat()

    with get_connection() as connection:

        connection.execute("""
            INSERT INTO solution_knowledge_base (

                error_fingerprint,
                exception_type,
                error_code,
                programming_language,
                affected_service,
                environment_context,
                environment_key,
                source_incident_id,
                problem,
                diagnosis,
                solution,
                verification_evidence,
                verified_by,
                verification_status,
                verified_at

            )

            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?
            )

            ON CONFLICT (
                error_fingerprint,
                affected_service,
                environment_key
            )

            DO UPDATE SET

                source_incident_id =
                    excluded.source_incident_id,

                problem = excluded.problem,

                diagnosis = excluded.diagnosis,

                solution = excluded.solution,

                verification_evidence =
                    excluded.verification_evidence,

                verified_by = excluded.verified_by,

                verification_status = 'VERIFIED',

                verified_at = excluded.verified_at,

                updated_at = CURRENT_TIMESTAMP

        """, (

            fingerprint,

            technical.get("exception_type"),

            technical.get("error_code"),

            technical.get("programming_language"),

            affected_service,

            json.dumps(environment_context),

            environment_key,

            int(workflow["incident_id"]),

            str(diagnosis.get("problem", "")),

            json.dumps(
                diagnosis,
                default=str
            ),

            applied_solution.strip(),

            verification_evidence.strip(),

            verified_by.strip(),

            "VERIFIED",

            verified_at

        ))

        record = connection.execute("""
            SELECT id
            FROM solution_knowledge_base

            WHERE error_fingerprint = ?

            AND affected_service = ?

            AND environment_key = ?

        """, (
            fingerprint,
            affected_service,
            environment_key
        )).fetchone()

        if record is None:

            raise RuntimeError(
                "Failed to retrieve saved solution."
            )

        solution_id = record[0]

    return solution_id


# ==========================================
# FIND PREVIOUSLY VERIFIED SOLUTION
# ==========================================

def find_verified_solution(
    error_fingerprint,
    affected_service,
    environment_context
):

    fingerprint = validate_fingerprint(
        error_fingerprint
    )

    environment_key = generate_environment_key(
        environment_context
    )

    with get_connection() as connection:

        connection.row_factory = sqlite3.Row

        result = connection.execute("""
            SELECT *
            FROM solution_knowledge_base

            WHERE error_fingerprint = ?

            AND affected_service = ?

            AND environment_key = ?

            AND verification_status = 'VERIFIED'

            ORDER BY verified_at DESC

            LIMIT 1

        """, (
            fingerprint,
            affected_service,
            environment_key
        )).fetchone()

        if result is None:

            return None

        record = dict(result)

    record["diagnosis"] = json.loads(
        record["diagnosis"]
    )

    record["environment_context"] = json.loads(
        record["environment_context"]
    )

    # A previously verified solution does not
    # automatically resolve a new incident.

    record["requires_human_approval"] = True

    record["current_incident_verified"] = False

    record["execution_authorized"] = False

    return record


# ==========================================
# RECORD SOLUTION REUSE
# ==========================================

def record_solution_reuse(solution_id):

    with get_connection() as connection:

        result = connection.execute("""
            UPDATE solution_knowledge_base

            SET reuse_count = reuse_count + 1,

                updated_at = CURRENT_TIMESTAMP

            WHERE id = ?

            AND verification_status = 'VERIFIED'

        """, (
            int(solution_id),
        ))

        updated = result.rowcount == 1

    return updated
import sqlite3

from contextlib import closing
from datetime import datetime, timezone

from drain3 import TemplateMiner
from drain3.template_miner_config import TemplateMinerConfig
from drain3.persistence_handler import PersistenceHandler

from loglens.storage.database import DB_PATH
from loglens.agents.evidence_sanitizer import sanitize_value


BATCH_SIZE = 500

NORMAL_PATTERN_THRESHOLD = 10

ERROR_LEVELS = {
    "ERROR",
    "SEVERE",
    "CRITICAL",
    "FATAL"
}


# ==========================================
# TIMESTAMP UTILITY
# ==========================================

def current_timestamp():

    return datetime.now(
        timezone.utc
    ).isoformat()


# ==========================================
# SQLITE DRAIN3 PERSISTENCE
# ==========================================

class SQLitePatternPersistence(PersistenceHandler):

    def __init__(self, connection, component):

        self.connection = connection
        self.component = component

    def save_state(self, state):

        self.connection.execute("""
            INSERT INTO live_template_states (
                component,
                miner_state,
                updated_at
            )
            VALUES (?, ?, ?)

            ON CONFLICT(component)
            DO UPDATE SET
                miner_state = excluded.miner_state,
                updated_at = excluded.updated_at
        """, (
            self.component,
            sqlite3.Binary(state),
            current_timestamp()
        ))

    def load_state(self):

        row = self.connection.execute("""
            SELECT miner_state

            FROM live_template_states

            WHERE component = ?
        """, (
            self.component,
        )).fetchone()

        return bytes(row[0]) if row else None


# ==========================================
# PERSISTENT TEMPLATE MINER
# ==========================================

class LiveTemplateMiner:

    def __init__(self, db_path=None):

        self.db_path = (
            db_path
            if db_path is not None
            else DB_PATH
        )

        self.initialize_database()

    # ======================================
    # INITIALIZE DATABASE
    # ======================================

    def initialize_database(self):

        with closing(
            sqlite3.connect(
                self.db_path,
                timeout=30
            )
        ) as connection:

            with connection:

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    live_template_states (

                        component TEXT PRIMARY KEY,

                        miner_state BLOB NOT NULL,

                        updated_at TEXT NOT NULL
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    live_log_patterns (

                        id INTEGER PRIMARY KEY
                            AUTOINCREMENT,

                        component TEXT NOT NULL,

                        cluster_id INTEGER NOT NULL,

                        template TEXT NOT NULL,

                        occurrence_count INTEGER
                            NOT NULL DEFAULT 0,

                        error_count INTEGER
                            NOT NULL DEFAULT 0,

                        warning_count INTEGER
                            NOT NULL DEFAULT 0,

                        first_seen TEXT NOT NULL,

                        last_seen TEXT NOT NULL,

                        status TEXT NOT NULL,

                        updated_at TEXT NOT NULL,

                        UNIQUE(component, cluster_id)
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    live_pattern_assignments (

                        log_id INTEGER PRIMARY KEY,

                        pattern_id INTEGER NOT NULL,

                        is_new_pattern INTEGER
                            NOT NULL DEFAULT 0,

                        processed_at TEXT NOT NULL,

                        FOREIGN KEY(pattern_id)
                            REFERENCES live_log_patterns(id)
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_live_patterns_component

                    ON live_log_patterns(component)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_live_patterns_status

                    ON live_log_patterns(status)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_pattern_assignments_pattern

                    ON live_pattern_assignments(pattern_id)
                """)

    # ======================================
    # RESTORE APPLICATION MINER
    # ======================================

    def create_miner(self, connection, component):

        config = TemplateMinerConfig()

        config.profiling_enabled = False

        persistence = SQLitePatternPersistence(
            connection,
            component
        )

        return TemplateMiner(
            persistence_handler=persistence,
            config=config
        )

    # ======================================
    # CLASSIFY PATTERN
    # ======================================

    @staticmethod
    def classify_pattern(
        occurrence_count,
        error_count,
        warning_count
    ):

        if error_count > 0:

            return "UNUSUAL"

        if warning_count > 0:

            return "WATCH"

        if occurrence_count < NORMAL_PATTERN_THRESHOLD:

            return "WATCH"

        return "NORMAL"

    # ======================================
    # NORMALIZE LOG LEVEL
    # ======================================

    @staticmethod
    def normalize_level(level):

        level = str(
            level or "UNKNOWN"
        ).strip().upper()

        if level == "WARN":

            return "WARNING"

        return level

    # ======================================
    # PROCESS INDIVIDUAL LOG
    # ======================================

    def process_log(
        self,
        connection,
        miner,
        log
    ):

        log_id = int(log["id"])

        component = str(
            log["component"]
        )

        timestamp = str(
            log["timestamp"]
        )

        level = self.normalize_level(
            log["level"]
        )

        # Prevent processing a stored log twice.

        existing = connection.execute("""
            SELECT pattern_id, is_new_pattern

            FROM live_pattern_assignments

            WHERE log_id = ?
        """, (log_id,)).fetchone()

        if existing:

            return {
                "status": "ALREADY_PROCESSED",
                "log_id": log_id,
                "pattern_id": existing["pattern_id"]
            }

        # Mask recognized sensitive information
        # before learning the pattern.

        message = sanitize_value(
            str(log["message"] or "")
        )

        if not message.strip():

            return {
                "status": "SKIPPED",
                "log_id": log_id
            }

        mined = miner.add_log_message(
            message
        )

        cluster_id = int(
            mined["cluster_id"]
        )

        template = str(
            mined["template_mined"]
        )

        existing_pattern = connection.execute("""
            SELECT *

            FROM live_log_patterns

            WHERE component = ?

              AND cluster_id = ?
        """, (
            component,
            cluster_id
        )).fetchone()

        is_new_pattern = (
            existing_pattern is None
        )

        is_error = int(
            level in ERROR_LEVELS
        )

        is_warning = int(
            level == "WARNING"
        )

        if is_new_pattern:

            status = self.classify_pattern(
                1,
                is_error,
                is_warning
            )

            cursor = connection.execute("""
                INSERT INTO live_log_patterns (

                    component,

                    cluster_id,

                    template,

                    occurrence_count,

                    error_count,

                    warning_count,

                    first_seen,

                    last_seen,

                    status,

                    updated_at
                )

                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (

                component,

                cluster_id,

                template,

                1,

                is_error,

                is_warning,

                timestamp,

                timestamp,

                status,

                current_timestamp()
            ))

            pattern_id = cursor.lastrowid

        else:

            pattern_id = existing_pattern["id"]

            occurrence_count = (
                existing_pattern["occurrence_count"]
                + 1
            )

            error_count = (
                existing_pattern["error_count"]
                + is_error
            )

            warning_count = (
                existing_pattern["warning_count"]
                + is_warning
            )

            status = self.classify_pattern(

                occurrence_count,

                error_count,

                warning_count
            )

            connection.execute("""
                UPDATE live_log_patterns

                SET template = ?,

                    occurrence_count = ?,

                    error_count = ?,

                    warning_count = ?,

                    first_seen = MIN(first_seen, ?),

                    last_seen = MAX(last_seen, ?),

                    status = ?,

                    updated_at = ?

                WHERE id = ?
            """, (

                template,

                occurrence_count,

                error_count,

                warning_count,

                timestamp,

                timestamp,

                status,

                current_timestamp(),

                pattern_id
            ))

        # Associate the original log with its
        # stable, globally unique pattern ID.

        connection.execute("""
            INSERT INTO live_pattern_assignments (

                log_id,

                pattern_id,

                is_new_pattern,

                processed_at
            )

            VALUES (?, ?, ?, ?)
        """, (

            log_id,

            pattern_id,

            int(is_new_pattern),

            current_timestamp()
        ))

        return {

            "status": "PROCESSED",

            "log_id": log_id,

            "pattern_id": pattern_id,

            "component": component,

            "template": template,

            "is_new_pattern": is_new_pattern,

            "pattern_status": status
        }

    # ======================================
    # PROCESS INCOMING LOG BATCH
    # ======================================

    def process_batch(self, limit=BATCH_SIZE):

        limit = max(
            1,
            min(int(limit), 1000)
        )

        statistics = {

            "processed": 0,

            "new_patterns": 0,

            "existing_patterns": 0,

            "skipped": 0
        }

        with closing(
            sqlite3.connect(
                self.db_path,
                timeout=30
            )
        ) as connection:

            connection.row_factory = sqlite3.Row

            connection.execute(
                "PRAGMA foreign_keys = ON"
            )

            with connection:

                connection.execute(
                    "BEGIN IMMEDIATE"
                )

                logs = connection.execute("""
                    SELECT

                        l.id,

                        l.timestamp,

                        l.component,

                        l.level,

                        l.message

                    FROM live_log_entries l

                    WHERE l.message IS NOT NULL

                      AND TRIM(l.message) != ''

                      AND l.component IS NOT NULL

                      AND TRIM(l.component) != ''

                      AND NOT EXISTS (

                          SELECT 1

                          FROM live_pattern_assignments p

                          WHERE p.log_id = l.id
                      )

                    ORDER BY l.id ASC

                    LIMIT ?
                """, (limit,)).fetchall()

                miners = {}

                for row in logs:

                    log = dict(row)

                    component = str(
                        log["component"]
                    )

                    if component not in miners:

                        miners[component] = (
                            self.create_miner(
                                connection,
                                component
                            )
                        )

                    result = self.process_log(

                        connection,

                        miners[component],

                        log
                    )

                    if result["status"] != "PROCESSED":

                        statistics["skipped"] += 1

                        continue

                    statistics["processed"] += 1

                    if result["is_new_pattern"]:

                        statistics["new_patterns"] += 1

                    else:

                        statistics["existing_patterns"] += 1

                # Save all miner states before committing.
                # Pattern counts and assignments are committed
                # together with their learned Drain3 state.

                for miner in miners.values():

                    miner.save_state(
                        "Completed live log batch"
                    )

        return statistics

    # ======================================
    # LOAD CUSTOMER ERROR PATTERNS
    # ======================================

    def load_patterns(
        self,
        component=None,
        status=None,
        search=None,
        limit=100
    ):

        conditions = []

        parameters = []

        if component is not None:

            conditions.append("component = ?")

            parameters.append(component)

        if status is not None:

            conditions.append("status = ?")

            parameters.append(
                str(status).upper()
            )

        if search:

            conditions.append("template LIKE ?")

            parameters.append(f"%{search}%")

        where_clause = ""

        if conditions:

            where_clause = (
                "WHERE "
                + " AND ".join(conditions)
            )

        parameters.append(
            max(1, min(int(limit), 1000))
        )

        with closing(
            sqlite3.connect(
                self.db_path,
                timeout=30
            )
        ) as connection:

            connection.row_factory = sqlite3.Row

            rows = connection.execute(

                f"""
                    SELECT *

                    FROM live_log_patterns

                    {where_clause}

                    ORDER BY
                        occurrence_count DESC,
                        id ASC

                    LIMIT ?
                """,

                parameters

            ).fetchall()

        return [
            dict(row)
            for row in rows
        ]

    # ======================================
    # LOAD PATTERN STATISTICS
    # ======================================

    def get_statistics(self):

        with closing(
            sqlite3.connect(
                self.db_path,
                timeout=30
            )
        ) as connection:

            patterns = connection.execute("""
                SELECT COUNT(*)
                FROM live_log_patterns
            """).fetchone()[0]

            processed = connection.execute("""
                SELECT COUNT(*)
                FROM live_pattern_assignments
            """).fetchone()[0]

            components = connection.execute("""
                SELECT COUNT(*)
                FROM live_template_states
            """).fetchone()[0]

            rows = connection.execute("""
                SELECT status, COUNT(*)

                FROM live_log_patterns

                GROUP BY status
            """).fetchall()

        statistics = {

            "total_patterns": patterns,

            "processed_logs": processed,

            "monitored_components": components,

            "NORMAL": 0,

            "WATCH": 0,

            "UNUSUAL": 0
        }

        for status, count in rows:

            statistics[status] = count

        return statistics

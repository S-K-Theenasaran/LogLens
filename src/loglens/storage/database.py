import sqlite3
import json
from pathlib import Path

import pandas as pd
from loglens.analysis.error_fingerprint import (
    generate_error_fingerprint
)


DB_PATH = Path("data/loglens.db")


# ==========================================
# TECHNICAL METADATA SCHEMA
# ==========================================
TECHNICAL_COLUMNS = {
    "exception_type": "TEXT",
    "exception_types": "TEXT DEFAULT '[]'",
    "error_code": "TEXT",
    "error_codes": "TEXT DEFAULT '[]'",
    "programming_language": "TEXT DEFAULT 'Unknown'",
    "source_file": "TEXT",
    "source_line": "INTEGER",
    "source_column": "INTEGER",
    "stack_trace": "TEXT",
    "has_stack_trace": "INTEGER DEFAULT 0",
    "error_fingerprint": "TEXT"
}



# ==========================================
# MIGRATE EXISTING DATABASE
# ==========================================

def migrate_technical_metadata(connection):

    existing_columns = {
        row[1]
        for row in connection.execute(
            "PRAGMA table_info(live_log_entries)"
        ).fetchall()
    }

    for column, definition in TECHNICAL_COLUMNS.items():

        if column not in existing_columns:

            connection.execute(
                f"ALTER TABLE live_log_entries "
                f"ADD COLUMN {column} {definition}"
            )

            print(
                f"Database column added: {column}"
            )
    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_live_error_fingerprint
        ON live_log_entries(error_fingerprint)
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_live_exception_type
        ON live_log_entries(exception_type)
    """)

    connection.execute("""
        CREATE INDEX IF NOT EXISTS idx_live_error_code
        ON live_log_entries(error_code)
    """)


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

def initialize_database():
    """Create and migrate the LogLens database."""

    DB_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with sqlite3.connect(
        DB_PATH,
        timeout=30
    ) as connection:

        connection.executescript("""
            CREATE TABLE IF NOT EXISTS log_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL,
                imported_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS log_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL,
                line_number INTEGER,
                timestamp TEXT,
                level TEXT,
                component TEXT,
                message TEXT,

                FOREIGN KEY (file_id)
                    REFERENCES log_files(id)
            );

            CREATE TABLE IF NOT EXISTS parse_failures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL,
                line_number INTEGER,
                raw_line TEXT,

                FOREIGN KEY (file_id)
                    REFERENCES log_files(id)
            );

            CREATE TABLE IF NOT EXISTS live_log_entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                level TEXT NOT NULL,
                component TEXT NOT NULL,
                message TEXT NOT NULL,
                raw_log TEXT NOT NULL,
                received_at TEXT DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS live_predictions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                window_start TEXT NOT NULL,
                window_size TEXT NOT NULL,
                isolation_anomaly INTEGER NOT NULL,
                lof_anomaly INTEGER NOT NULL,
                isolation_score REAL NOT NULL,
                lof_score REAL NOT NULL,
                is_anomaly INTEGER NOT NULL,
                model_agreement INTEGER NOT NULL,
                predicted_at TEXT DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(window_start, window_size)
            );

            CREATE TABLE IF NOT EXISTS live_explanations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                window_start TEXT NOT NULL,
                window_size TEXT NOT NULL,
                feature TEXT NOT NULL,
                observed_count REAL NOT NULL,
                baseline_average REAL NOT NULL,
                difference REAL NOT NULL,
                explanation TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(
                    window_start,
                    window_size,
                    feature
                ),

                FOREIGN KEY (window_start, window_size)
                    REFERENCES live_predictions(
                        window_start,
                        window_size
                    )
            );

            CREATE INDEX IF NOT EXISTS idx_live_logs_timestamp
                ON live_log_entries(timestamp);
        """)

        connection.execute("BEGIN IMMEDIATE")

        migrate_technical_metadata(connection)

    print("LogLens database initialized successfully!")


# ==========================================
# NORMALIZE OPTIONAL VALUES
# ==========================================

def normalize_optional_text(value):

    if value is None:
        return None

    if pd.isna(value):
        return None

    value = str(value).strip()

    return value if value else None


def normalize_optional_integer(value):

    if value is None:
        return None

    if pd.isna(value):
        return None

    try:

        return int(value)

    except (ValueError, TypeError, OverflowError):

        return None


def serialize_list(value):

    if isinstance(value, (list, tuple)):

        return json.dumps(
            list(value),
            ensure_ascii=False
        )

    return "[]"


def deserialize_list(value):

    if value is None:
        return []

    try:

        result = json.loads(value)

        if isinstance(result, list):
            return result

    except (json.JSONDecodeError, TypeError):

        pass

    return []


# ==========================================
# SAVE INCOMING LIVE LOGS
# ==========================================

def save_live_log(parsed_log, raw_log):
    """Store live logs, technical metadata and fingerprints."""

    exception_type = normalize_optional_text(
        parsed_log.get("exception_type")
    )

    exception_types = serialize_list(
        parsed_log.get("exception_types")
    )

    error_code = normalize_optional_text(
        parsed_log.get("error_code")
    )

    error_codes = serialize_list(
        parsed_log.get("error_codes")
    )

    programming_language = (
        normalize_optional_text(
            parsed_log.get("programming_language")
        )
        or "Unknown"
    )

    source_file = normalize_optional_text(
        parsed_log.get("source_file")
    )

    source_line = normalize_optional_integer(
        parsed_log.get("source_line")
    )

    source_column = normalize_optional_integer(
        parsed_log.get("source_column")
    )

    stack_trace = parsed_log.get("stack_trace")

    if stack_trace is None or pd.isna(stack_trace):
        stack_trace = None
    else:
        stack_trace = str(stack_trace)

    has_stack_trace = int(bool(stack_trace))

    error_fingerprint = None

    level = str(
        parsed_log["level"]
    ).strip().upper()

    if (
        level in {"ERROR", "CRITICAL", "FATAL"}
        or exception_type
        or error_code
    ):
        error_fingerprint = generate_error_fingerprint(
            parsed_log
        )

    with sqlite3.connect(
        DB_PATH,
        timeout=30
    ) as connection:

        connection.execute("""
            INSERT INTO live_log_entries (
                timestamp,
                level,
                component,
                message,
                raw_log,
                exception_type,
                exception_types,
                error_code,
                error_codes,
                programming_language,
                source_file,
                source_line,
                source_column,
                stack_trace,
                has_stack_trace,
                error_fingerprint
            )

            VALUES (
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?,
                ?
            )

        """, (
            parsed_log["timestamp"].strftime(
                "%Y-%m-%d %H:%M:%S"
            ),
            parsed_log["level"],
            parsed_log["component"],
            parsed_log["message"],
            raw_log,
            exception_type,
            exception_types,
            error_code,
            error_codes,
            programming_language,
            source_file,
            source_line,
            source_column,
            stack_trace,
            has_stack_trace,
            error_fingerprint
        ))


# ==========================================
# LOAD ALL LIVE LOGS
# ==========================================

def load_live_logs():
    """Retrieve all live logs in the original format."""

    with sqlite3.connect(DB_PATH) as connection:

        logs = pd.read_sql_query("""
            SELECT
                id,
                timestamp,
                level,
                component,
                message,
                raw_log

            FROM live_log_entries

            ORDER BY timestamp ASC, id ASC

        """, connection)

    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"]
    )

    return logs


# ==========================================
# LOAD NEW LIVE LOGS INCREMENTALLY
# ==========================================

def load_new_live_logs(
    last_processed_id=0,
    limit=1000
):

    if limit <= 0:
        raise ValueError(
            "Limit must be greater than zero."
        )

    with sqlite3.connect(DB_PATH) as connection:

        logs = pd.read_sql_query("""
            SELECT
                id,
                timestamp,
                level,
                component,
                message,
                raw_log,
                error_fingerprint

            FROM live_log_entries

            WHERE id > ?

            ORDER BY id ASC

            LIMIT ?

        """, connection, params=(
            int(last_processed_id),
            int(limit)
        ))

    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"]
    )

    return logs

# ==========================================
# LOAD TECHNICAL ERROR LOGS
# ==========================================

def load_technical_logs(
    last_processed_id=0,
    limit=1000
):
    """Retrieve technical error evidence for AI agents."""

    if limit <= 0:

        raise ValueError(
            "Limit must be greater than zero."
        )

    with sqlite3.connect(DB_PATH) as connection:

        logs = pd.read_sql_query("""
            SELECT
                id,
                timestamp,
                level,
                component,
                message,
                raw_log,
                exception_type,
                exception_types,
                error_code,
                error_codes,
                programming_language,
                source_file,
                source_line,
                source_column,
                stack_trace,
                has_stack_trace
                error_fingerprint

            FROM live_log_entries

            WHERE id > ?

              AND (
                  UPPER(level) IN (
                      'ERROR',
                      'CRITICAL',
                      'FATAL'
                  )

                  OR exception_type IS NOT NULL

                  OR error_code IS NOT NULL
              )

            ORDER BY id ASC

            LIMIT ?

        """, connection, params=(
            int(last_processed_id),
            int(limit)
        ))

    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"],
        errors="coerce"
    )

    logs["exception_types"] = (
        logs["exception_types"]
        .apply(deserialize_list)
    )

    logs["error_codes"] = (
        logs["error_codes"]
        .apply(deserialize_list)
    )

    return logs


# ==========================================
# LOAD SPECIFIC LOG BY ID
# ==========================================

def load_technical_log(log_id):
    """Retrieve one log with its full technical details."""

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        row = connection.execute("""
            SELECT *

            FROM live_log_entries

            WHERE id = ?

        """, (int(log_id),)).fetchone()

    if row is None:
        return None

    result = dict(row)

    result["exception_types"] = deserialize_list(
        result.get("exception_types")
    )

    result["error_codes"] = deserialize_list(
        result.get("error_codes")
    )

    result["has_stack_trace"] = bool(
        result.get("has_stack_trace")
    )

    return result


# ==========================================
# GET LATEST LIVE LOG ID
# ==========================================

def get_latest_log_id():

    with sqlite3.connect(DB_PATH) as connection:

        result = connection.execute("""
            SELECT COALESCE(MAX(id), 0)

            FROM live_log_entries

        """).fetchone()

    return int(result[0])


# ==========================================
# LOAD RECENT SECURITY DETECTION CONTEXT
# ==========================================

def load_recent_live_logs(
    before_id,
    seconds=120
):

    if seconds < 0:
        raise ValueError(
            "Seconds cannot be negative."
        )

    with sqlite3.connect(DB_PATH) as connection:

        logs = pd.read_sql_query("""
            SELECT
                id,
                timestamp,
                level,
                component,
                message,
                raw_log,
                error_fingerprint

            FROM live_log_entries

            WHERE id <= ?

              AND timestamp >= datetime(
                  (
                      SELECT timestamp
                      FROM live_log_entries
                      WHERE id = ?
                  ),
                  ?
              )

            ORDER BY timestamp ASC, id ASC

        """, connection, params=(
            int(before_id),
            int(before_id),
            f"-{int(seconds)} seconds"
        ))

    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"]
    )

    return logs
# ==========================================
# SAVE LIVE ML PREDICTIONS
# ==========================================

def save_live_predictions(
    results,
    window_size
):

    if results.empty:
        return

    with sqlite3.connect(DB_PATH) as connection:

        for timestamp, row in results.iterrows():

            connection.execute("""
                INSERT INTO live_predictions (
                    window_start,
                    window_size,
                    isolation_anomaly,
                    lof_anomaly,
                    isolation_score,
                    lof_score,
                    is_anomaly,
                    model_agreement
                )

                VALUES (?, ?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT(window_start, window_size)
                DO NOTHING

            """, (
                timestamp.strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),

                window_size,

                int(row["isolation_anomaly"]),

                int(row["lof_anomaly"]),

                float(row["isolation_score"]),

                float(row["lof_score"]),

                int(row["is_anomaly"]),

                int(row["model_agreement"])
            ))


# ==========================================
# SAVE LIVE ANOMALY EXPLANATIONS
# ==========================================

def save_live_explanations(
    explanations,
    window_size
):

    if explanations.empty:
        return

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        for _, row in explanations.iterrows():

            connection.execute("""
                INSERT INTO live_explanations (
                    window_start,
                    window_size,
                    feature,
                    observed_count,
                    baseline_average,
                    difference,
                    explanation
                )

                VALUES (?, ?, ?, ?, ?, ?, ?)

                ON CONFLICT(
                    window_start,
                    window_size,
                    feature
                )
                DO NOTHING

            """, (
                row["timestamp"].strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),

                window_size,

                str(row["feature"]),

                float(row["observed_count"]),

                float(row["baseline_average"]),

                float(row["difference"]),

                str(row["explanation"])
            ))


# ==========================================
# LOAD LIVE ML PREDICTIONS
# ==========================================

def load_live_predictions(window_size="10s"):

    with sqlite3.connect(DB_PATH) as connection:

        predictions = pd.read_sql_query("""
            SELECT
                window_start,
                isolation_anomaly,
                lof_anomaly,
                isolation_score,
                lof_score,
                is_anomaly,
                model_agreement

            FROM live_predictions

            WHERE window_size = ?

            ORDER BY window_start ASC

        """, connection, params=(
            window_size,
        ))

    predictions["window_start"] = pd.to_datetime(
        predictions["window_start"]
    )

    predictions = predictions.set_index(
        "window_start"
    )

    return predictions


# ==========================================
# MAIN
# ==========================================

if __name__ == "__main__":
    initialize_database()
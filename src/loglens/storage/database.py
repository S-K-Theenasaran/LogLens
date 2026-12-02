import sqlite3
from pathlib import Path

import pandas as pd

DB_PATH = Path("data/loglens.db")


def initialize_database():
    """Create the LogLens database and its initial tables."""

    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DB_PATH) as connection:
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
                FOREIGN KEY (file_id) REFERENCES log_files(id)
            );

            CREATE TABLE IF NOT EXISTS parse_failures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_id INTEGER NOT NULL,
                line_number INTEGER,
                raw_line TEXT,
                FOREIGN KEY (file_id) REFERENCES log_files(id)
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
                UNIQUE(window_start, window_size, feature),
                FOREIGN KEY (window_start, window_size)
                    REFERENCES live_predictions(window_start, window_size)
            );
        """)

    print("LogLens database initialized successfully!")


def save_live_log(parsed_log, raw_log):
    """Store a received server log in SQLite."""

    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("""
            INSERT INTO live_log_entries (
                timestamp,
                level,
                component,
                message,
                raw_log
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            parsed_log["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
            parsed_log["level"],
            parsed_log["component"],
            parsed_log["message"],
            raw_log
        ))


def load_live_logs():
    """Retrieve stored live logs as a Pandas DataFrame."""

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

    logs["timestamp"] = pd.to_datetime(logs["timestamp"])

    return logs


def save_live_predictions(results, window_size):
    """Store anomaly predictions in SQLite."""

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
                timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                window_size,
                int(row["isolation_anomaly"]),
                int(row["lof_anomaly"]),
                float(row["isolation_score"]),
                float(row["lof_score"]),
                int(row["is_anomaly"]),
                int(row["model_agreement"])
            ))


def save_live_explanations(explanations, window_size):
    """Store live anomaly explanations in SQLite."""

    if explanations.empty:
        return

    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("PRAGMA foreign_keys = ON")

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
                ON CONFLICT(window_start, window_size, feature)
                DO NOTHING
            """, (
                row["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                window_size,
                str(row["feature"]),
                float(row["observed_count"]),
                float(row["baseline_average"]),
                float(row["difference"]),
                str(row["explanation"])
            ))


def load_live_predictions(window_size="10s"):
    """Retrieve stored live anomaly predictions."""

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
        """, connection, params=(window_size,))

    predictions["window_start"] = pd.to_datetime(
        predictions["window_start"]
    )

    predictions = predictions.set_index("window_start")

    return predictions


if __name__ == "__main__":
    initialize_database()
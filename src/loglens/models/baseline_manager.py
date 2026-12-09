import json
import sqlite3
import pandas as pd

from contextlib import closing

from loglens.storage.database import DB_PATH

from loglens.features.live_features import (
    build_live_features,
    SUPPORTED_INTERVALS
)

from loglens.models.live_anomaly_detector import (
    LiveAnomalyDetector,
    MIN_TRAINING_WINDOWS,
    MAX_TRAINING_WINDOWS
)


class BaselineManager:

    def __init__(self, db_path=None):

        self.db_path = (
            db_path if db_path is not None else DB_PATH
        )

        self.initialize_database()

    # ==========================================
    # DATABASE INITIALIZATION
    # ==========================================

    def initialize_database(self):

        with closing(
            sqlite3.connect(self.db_path, timeout=30)
        ) as connection:

            with connection:

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    live_ml_baselines (

                        interval_minutes INTEGER PRIMARY KEY,

                        baseline_json TEXT NOT NULL,

                        source_log_id INTEGER NOT NULL,

                        live_from TEXT NOT NULL,

                        created_at TEXT NOT NULL
                    )
                """)

    # ==========================================
    # CREATE HISTORICAL BASELINE
    # ==========================================

    def create_baseline(self, interval_minutes=5):

        if interval_minutes not in SUPPORTED_INTERVALS:

            raise ValueError(
                "Supported intervals are 1, 5 and 15."
            )

        existing = self.load_baseline(interval_minutes)

        if existing is not None:

            print("Existing baseline preserved.")

            return existing

        created_at = pd.Timestamp.now(tz="UTC")

        live_from = created_at.floor(
            f"{interval_minutes}min"
        )

        with closing(
            sqlite3.connect(self.db_path, timeout=30)
        ) as connection:

            connection.execute("BEGIN")

            source_log_id = connection.execute("""
                SELECT COALESCE(MAX(id), 0)
                FROM live_log_entries
            """).fetchone()[0]

            logs = pd.read_sql_query("""
                SELECT

                    l.id,

                    l.timestamp,

                    l.component,

                    l.level,

                    p.pattern_id AS template_id

                FROM live_log_entries l

                LEFT JOIN live_pattern_assignments p
                    ON p.log_id = l.id

                WHERE l.id <= ?

                ORDER BY l.id
            """, connection, params=(source_log_id,))

        if logs.empty:

            raise ValueError(
                "No historical logs available."
            )

        logs["timestamp"] = pd.to_datetime(
            logs["timestamp"],
            utc=True,
            errors="coerce"
        )

        logs["component"] = (
            logs["component"]
            .astype(str)
            .str.strip()
        )

        logs = logs.dropna(
            subset=["timestamp"]
        )

        logs = logs[
            logs["timestamp"] < live_from
        ].copy()

        if logs.empty:

            raise ValueError(
                "No completed historical windows."
            )

        if logs["template_id"].isna().any():

            raise ValueError(
                "Complete pattern mining before "
                "creating a training baseline."
            )

        features = build_live_features(
            logs,
            interval_minutes=interval_minutes,
            now=live_from
        )

        baseline_records = []

        known_patterns = {}

        application_status = []

        # ======================================
        # SELECT BASELINES PER APPLICATION
        # ======================================

        for component, windows in features.groupby(
            "component"
        ):

            candidates = windows[
                (windows["error_count"] == 0)
                & (windows["critical_count"] == 0)
                & (windows["unknown_pattern_count"] == 0)
            ].copy()

            candidates = (
                candidates
                .sort_values("timestamp")
                .tail(MAX_TRAINING_WINDOWS)
            )

            if len(candidates) < MIN_TRAINING_WINDOWS:

                application_status.append({

                    "component": component,

                    "status": "INSUFFICIENT_BASELINE",

                    "training_windows": len(candidates)
                })

                continue

            # Learn known patterns only from
            # selected baseline windows.

            application_logs = logs[
                logs["component"] == component
            ].copy()

            application_logs["window_start"] = (
                application_logs["timestamp"]
                .dt.floor(f"{interval_minutes}min")
            )

            selected_logs = application_logs[
                application_logs["window_start"].isin(
                    candidates["timestamp"]
                )
            ].copy()

            pattern_ids = sorted({

                int(pattern_id)

                for pattern_id in
                selected_logs["template_id"].dropna()
            })

            known_patterns[component] = pattern_ids

            # Rebuild the baseline using the same
            # vocabulary that live prediction will use.

            application_baseline = build_live_features(

                selected_logs,

                interval_minutes=interval_minutes,

                known_template_ids=pattern_ids,

                now=live_from
            )

            records = json.loads(
                application_baseline.to_json(
                    orient="records",
                    date_format="iso"
                )
            )

            baseline_records.extend(records)

            application_status.append({

                "component": component,

                "status": "READY",

                "training_windows": len(
                    application_baseline
                )
            })

        baseline = {

            "version": 1,

            "interval_minutes": interval_minutes,

            "created_at": created_at.isoformat(),

            "live_from": live_from.isoformat(),

            "source_log_id": int(source_log_id),

            "known_patterns": known_patterns,

            "training_features": baseline_records,

            "applications": application_status
        }

        # Save the selected baseline rather than
        # automatically replacing it on every restart.

        with closing(
            sqlite3.connect(self.db_path, timeout=30)
        ) as connection:

            with connection:

                connection.execute("""
                    INSERT OR IGNORE INTO live_ml_baselines (

                        interval_minutes,

                        baseline_json,

                        source_log_id,

                        live_from,

                        created_at
                    )

                    VALUES (?, ?, ?, ?, ?)
                """, (

                    interval_minutes,

                    json.dumps(
                        baseline,
                        allow_nan=False
                    ),

                    int(source_log_id),

                    live_from.isoformat(),

                    created_at.isoformat()
                ))

        return self.load_baseline(interval_minutes)

    # ==========================================
    # LOAD SAVED BASELINE
    # ==========================================

    def load_baseline(self, interval_minutes=5):

        with closing(
            sqlite3.connect(self.db_path, timeout=30)
        ) as connection:

            row = connection.execute("""
                SELECT baseline_json

                FROM live_ml_baselines

                WHERE interval_minutes = ?
            """, (interval_minutes,)).fetchone()

        if row is None:

            return None

        baseline = json.loads(row[0])

        if baseline.get("version") != 1:

            raise ValueError(
                "Unsupported baseline version."
            )

        return baseline

    # ==========================================
    # RESTORE AND TRAIN ML MODELS
    # ==========================================

    def train_detector(
        self,
        interval_minutes=5,
        sensitivity="MEDIUM"
    ):

        baseline = self.load_baseline(
            interval_minutes
        )

        if baseline is None:

            raise ValueError(
                "Create a baseline before training."
            )

        detector = LiveAnomalyDetector(
            sensitivity=sensitivity
        )

        records = baseline["training_features"]

        if not records:

            return detector, []

        features = pd.DataFrame(records)

        features["timestamp"] = pd.to_datetime(
            features["timestamp"],
            utc=True
        )

        results = detector.train(features)

        return detector, results

    # ==========================================
    # BUILD FEATURES FOR LIVE PREDICTION
    # ==========================================

    def prepare_live_features(
        self,
        logs,
        interval_minutes=5,
        now=None
    ):

        baseline = self.load_baseline(
            interval_minutes
        )

        if baseline is None:

            raise ValueError(
                "No saved baseline available."
            )

        logs = logs.copy()

        logs["timestamp"] = pd.to_datetime(
            logs["timestamp"],
            utc=True,
            errors="coerce"
        )

        logs["component"] = (
            logs["component"]
            .astype(str)
            .str.strip()
        )

        live_from = pd.Timestamp(
            baseline["live_from"]
        )

        # Prevent historical windows from being
        # submitted as new live alerts.

        logs = logs[
            logs["timestamp"] >= live_from
        ].copy()

        results = []

        for component, application_logs in logs.groupby(
            "component"
        ):

            known_patterns = baseline[
                "known_patterns"
            ].get(component, [])

            features = build_live_features(

                application_logs,

                interval_minutes=interval_minutes,

                known_template_ids=known_patterns,

                now=now
            )

            if not features.empty:

                results.append(features)

        if not results:

            return build_live_features(
                logs.iloc[0:0],
                interval_minutes=interval_minutes
            )

        return (
            pd.concat(results, ignore_index=True)
            .sort_values(["timestamp", "component"])
            .reset_index(drop=True)
        )

    # ==========================================
    # BASELINE STATUS
    # ==========================================

    def get_status(self, interval_minutes=5):

        baseline = self.load_baseline(
            interval_minutes
        )

        if baseline is None:

            return {"status": "NOT_INITIALIZED"}

        applications = baseline["applications"]

        ready = [

            application

            for application in applications

            if application["status"] == "READY"
        ]

        return {

            "status": (
                "READY" if ready
                else "INSUFFICIENT_BASELINE"
            ),

            "interval_minutes": interval_minutes,

            "created_at": baseline["created_at"],

            "live_from": baseline["live_from"],

            "source_log_id": baseline["source_log_id"],

            "ready_applications": len(ready),

            "learning_applications": (
                len(applications) - len(ready)
            ),

            "training_windows": len(
                baseline["training_features"]
            ),

            "applications": applications
        }

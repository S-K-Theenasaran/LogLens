import argparse
import json
import sqlite3
import time
import pandas as pd

from contextlib import closing

from loglens.storage.database import DB_PATH

from loglens.parsing.live_template_miner import (
    LiveTemplateMiner
)

from loglens.models.baseline_manager import (
    BaselineManager
)


# ==========================================
# WORKER CONFIGURATION
# ==========================================

CHECK_INTERVAL_SECONDS = 10

WINDOW_GRACE_SECONDS = 60

MAX_WINDOWS_PER_CYCLE = 12

PATTERN_BATCH_SIZE = 500

MAX_PATTERN_BATCHES = 5


class LiveAnalysisWorker:

    def __init__(
        self,
        db_path=None,
        interval_minutes=5,
        sensitivity="MEDIUM"
    ):

        self.db_path = (
            db_path if db_path is not None else DB_PATH
        )

        self.interval_minutes = interval_minutes

        self.sensitivity = sensitivity.upper()

        self.window_size = f"{interval_minutes}min"

        self.pattern_miner = LiveTemplateMiner(
            db_path=self.db_path
        )

        self.baseline_manager = BaselineManager(
            db_path=self.db_path
        )

        self.baseline = (
            self.baseline_manager.load_baseline(
                interval_minutes
            )
        )

        if self.baseline is None:

            raise ValueError(
                "No persistent baseline available "
                "for the selected monitoring interval."
            )

        self.detector, self.training_results = (
            self.baseline_manager.train_detector(
                interval_minutes=interval_minutes,
                sensitivity=self.sensitivity
            )
        )

        self.running = False

        self.initialize_database()

    # ==========================================
    # DATABASE CONNECTION
    # ==========================================

    def connect(self):

        connection = sqlite3.connect(
            self.db_path,
            timeout=30
        )

        connection.row_factory = sqlite3.Row

        return connection

    # ==========================================
    # INITIALIZE ANALYSIS STORAGE
    # ==========================================

    def initialize_database(self):

        with closing(self.connect()) as connection:

            with connection:

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    live_analysis_state (

                        interval_minutes INTEGER
                            PRIMARY KEY,

                        next_window TEXT NOT NULL,

                        updated_at TEXT NOT NULL
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    live_analysis_results (

                        id INTEGER PRIMARY KEY
                            AUTOINCREMENT,

                        interval_minutes INTEGER
                            NOT NULL,

                        component TEXT NOT NULL,

                        window_start TEXT NOT NULL,

                        window_end TEXT NOT NULL,

                        classification TEXT NOT NULL,

                        is_anomaly INTEGER,

                        total_logs INTEGER NOT NULL,

                        error_count INTEGER NOT NULL,

                        critical_count INTEGER NOT NULL,

                        unknown_pattern_count INTEGER
                            NOT NULL,

                        summary TEXT NOT NULL,

                        reasons_json TEXT NOT NULL,

                        result_json TEXT NOT NULL,

                        sensitivity TEXT NOT NULL,

                        created_at TEXT NOT NULL,

                        UNIQUE(
                            interval_minutes,
                            component,
                            window_start
                        )
                    )
                """)

                connection.execute("""
                    CREATE TABLE IF NOT EXISTS
                    live_anomaly_alerts (

                        id INTEGER PRIMARY KEY
                            AUTOINCREMENT,

                        interval_minutes INTEGER
                            NOT NULL,

                        component TEXT NOT NULL,

                        window_start TEXT NOT NULL,

                        window_end TEXT NOT NULL,

                        title TEXT NOT NULL,

                        summary TEXT NOT NULL,

                        classification TEXT NOT NULL,

                        priority TEXT NOT NULL,

                        total_logs INTEGER NOT NULL,

                        error_count INTEGER NOT NULL,

                        critical_count INTEGER NOT NULL,

                        unknown_pattern_count INTEGER
                            NOT NULL,

                        reasons_json TEXT NOT NULL,

                        seen INTEGER NOT NULL DEFAULT 0,

                        created_at TEXT NOT NULL,

                        UNIQUE(
                            interval_minutes,
                            component,
                            window_start
                        )
                    )
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_live_alerts_created

                    ON live_anomaly_alerts(created_at)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_live_alerts_component

                    ON live_anomaly_alerts(component)
                """)

                connection.execute("""
                    CREATE INDEX IF NOT EXISTS
                    idx_live_alerts_seen

                    ON live_anomaly_alerts(seen)
                """)

                connection.execute("""
                    INSERT OR IGNORE INTO
                    live_analysis_state (

                        interval_minutes,

                        next_window,

                        updated_at
                    )

                    VALUES (?, ?, ?)
                """, (

                    self.interval_minutes,

                    self.baseline["live_from"],

                    self.now().isoformat()
                ))

    # ==========================================
    # TIMESTAMP UTILITY
    # ==========================================

    @staticmethod
    def now():

        return pd.Timestamp.now(tz="UTC")

    # ==========================================
    # PROCESS NEW LOG PATTERNS
    # ==========================================

    def process_new_patterns(self):

        statistics = {

            "processed": 0,

            "new_patterns": 0,

            "existing_patterns": 0
        }

        for _ in range(MAX_PATTERN_BATCHES):

            result = self.pattern_miner.process_batch(
                limit=PATTERN_BATCH_SIZE
            )

            for key in statistics:

                statistics[key] += result[key]

            if result["processed"] < PATTERN_BATCH_SIZE:

                break

        return statistics

    # ==========================================
    # LOAD NEXT ANALYSIS WINDOW
    # ==========================================

    def load_next_window(self):

        with closing(self.connect()) as connection:

            row = connection.execute("""
                SELECT next_window

                FROM live_analysis_state

                WHERE interval_minutes = ?
            """, (self.interval_minutes,)).fetchone()

        return pd.Timestamp(row["next_window"])

    # ==========================================
    # LOAD LOGS FOR COMPLETED WINDOWS
    # ==========================================

    def load_window_logs(self, start, end):

        with closing(self.connect()) as connection:

            logs = pd.read_sql_query("""
                SELECT

                    l.id,

                    strftime(
                        '%Y-%m-%dT%H:%M:%SZ',
                        l.timestamp
                    ) AS timestamp,

                    l.component,

                    l.level,

                    p.pattern_id AS template_id

                FROM live_log_entries l

                LEFT JOIN live_pattern_assignments p
                    ON p.log_id = l.id

                WHERE datetime(l.timestamp)
                    >= datetime(?)

                  AND datetime(l.timestamp)
                    < datetime(?)

                ORDER BY l.id
            """, connection, params=(

                start.isoformat(),

                end.isoformat()
            ))

        return logs

    # ==========================================
    # ALERT PRIORITY
    # ==========================================

    @staticmethod
    def determine_priority(result):

        if result.get("critical_count", 0) > 0:

            return "HIGH"

        if (
            result.get("classification")
            == "STRONG_ANOMALY_SIGNAL"
            and result.get("error_count", 0) > 0
        ):

            return "HIGH"

        return "MEDIUM"

    # ==========================================
    # SAVE ANALYSIS RESULTS AND ALERTS
    # ==========================================

    def save_results(
        self,
        results,
        expected_start,
        next_window
    ):

        saved_results = 0

        saved_alerts = 0

        with closing(self.connect()) as connection:

            with connection:

                connection.execute("BEGIN IMMEDIATE")

                state = connection.execute("""
                    SELECT next_window

                    FROM live_analysis_state

                    WHERE interval_minutes = ?
                """, (
                    self.interval_minutes,
                )).fetchone()

                # Prevent duplicate processing if
                # another worker advanced the cursor.

                if (
                    pd.Timestamp(state["next_window"])
                    != expected_start
                ):

                    return {
                        "results": 0,
                        "alerts": 0,
                        "status": "CURSOR_CHANGED"
                    }

                for result in results:

                    start = pd.Timestamp(
                        result["timestamp"]
                    )

                    end = start + pd.Timedelta(
                        minutes=self.interval_minutes
                    )

                    component = result["component"]

                    classification = result[
                        "classification"
                    ]

                    is_anomaly = result.get(
                        "is_anomaly"
                    )

                    reasons_json = json.dumps(
                        result.get("reasons", []),
                        allow_nan=False
                    )

                    result_json = json.dumps(
                        result,
                        default=str,
                        allow_nan=False
                    )

                    created_at = self.now().isoformat()

                    cursor = connection.execute("""
                        INSERT OR IGNORE INTO
                        live_analysis_results (

                            interval_minutes,

                            component,

                            window_start,

                            window_end,

                            classification,

                            is_anomaly,

                            total_logs,

                            error_count,

                            critical_count,

                            unknown_pattern_count,

                            summary,

                            reasons_json,

                            result_json,

                            sensitivity,

                            created_at
                        )

                        VALUES (
                            ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, ?, ?, ?,
                            ?, ?, ?
                        )
                    """, (

                        self.interval_minutes,

                        component,

                        start.isoformat(),

                        end.isoformat(),

                        classification,

                        (
                            None if is_anomaly is None
                            else int(is_anomaly)
                        ),

                        result.get("total_logs", 0),

                        result.get("error_count", 0),

                        result.get("critical_count", 0),

                        result.get(
                            "unknown_pattern_count", 0
                        ),

                        result["summary"],

                        reasons_json,

                        result_json,

                        self.sensitivity,

                        created_at
                    ))

                    saved_results += cursor.rowcount

                    # Only detected anomalies generate
                    # ML alerts.

                    if is_anomaly is not True:

                        continue

                    priority = self.determine_priority(
                        result
                    )

                    title = (
                        f"Unusual activity in {component}"
                    )

                    cursor = connection.execute("""
                        INSERT OR IGNORE INTO
                        live_anomaly_alerts (

                            interval_minutes,

                            component,

                            window_start,

                            window_end,

                            title,

                            summary,

                            classification,

                            priority,

                            total_logs,

                            error_count,

                            critical_count,

                            unknown_pattern_count,

                            reasons_json,

                            seen,

                            created_at
                        )

                        VALUES (
                            ?, ?, ?, ?, ?, ?,
                            ?, ?, ?, ?, ?, ?,
                            ?, ?, ?
                        )
                    """, (

                        self.interval_minutes,

                        component,

                        start.isoformat(),

                        end.isoformat(),

                        title,

                        result["summary"],

                        classification,

                        priority,

                        result.get("total_logs", 0),

                        result.get("error_count", 0),

                        result.get("critical_count", 0),

                        result.get(
                            "unknown_pattern_count", 0
                        ),

                        reasons_json,

                        0,

                        created_at
                    ))

                    saved_alerts += cursor.rowcount

                # Advance the analysis cursor only
                # after all results are saved.

                connection.execute("""
                    UPDATE live_analysis_state

                    SET next_window = ?,

                        updated_at = ?

                    WHERE interval_minutes = ?
                """, (

                    next_window.isoformat(),

                    self.now().isoformat(),

                    self.interval_minutes
                ))

        return {

            "results": saved_results,

            "alerts": saved_alerts,

            "status": "COMPLETE"
        }

    # ==========================================
    # ATTACH WINDOW STATISTICS
    # ==========================================

    @staticmethod
    def attach_statistics(results, features):

        lookup = {

            (
                row["component"],
                pd.Timestamp(row["timestamp"])
            ): row

            for _, row in features.iterrows()
        }

        for result in results:

            key = (

                result["component"],

                pd.Timestamp(result["timestamp"])
            )

            window = lookup[key]

            for field in [

                "total_logs",

                "error_count",

                "critical_count",

                "unknown_pattern_count"

            ]:

                result[field] = int(window[field])

            result["root_cause_confirmed"] = False

        return results

    # ==========================================
    # ANALYZE COMPLETED LIVE WINDOWS
    # ==========================================

    def analyze_completed_windows(self):

        start = self.load_next_window()

        safe_end = (

            self.now()

            - pd.Timedelta(
                seconds=WINDOW_GRACE_SECONDS
            )

        ).floor(self.window_size)

        if start >= safe_end:

            return {

                "status": "WAITING_FOR_WINDOW",

                "results": 0,

                "alerts": 0
            }

        end = min(

            safe_end,

            start + pd.Timedelta(

                minutes=(
                    self.interval_minutes
                    * MAX_WINDOWS_PER_CYCLE
                )
            )
        )

        logs = self.load_window_logs(
            start,
            end
        )

        if logs.empty:

            return self.save_results(
                [],
                expected_start=start,
                next_window=end
            )

        # Do not finalize windows while their
        # pattern assignments are incomplete.

        if logs["template_id"].isna().any():

            return {

                "status": "WAITING_FOR_PATTERNS",

                "results": 0,

                "alerts": 0,

                "unassigned_logs": int(

                    logs["template_id"].isna().sum()
                )
            }

        features = (
            self.baseline_manager.prepare_live_features(

                logs,

                interval_minutes=self.interval_minutes,

                now=end
            )
        )

        results = self.detector.analyze(features)

        results = self.attach_statistics(
            results,
            features
        )

        return self.save_results(

            results,

            expected_start=start,

            next_window=end
        )

    # ==========================================
    # RUN ONE ANALYSIS CYCLE
    # ==========================================

    def run_cycle(self):

        patterns = self.process_new_patterns()

        analysis = self.analyze_completed_windows()

        return {

            "patterns": patterns,

            "analysis": analysis,

            "trained_applications": len(
                self.detector.models
            )
        }

    # ==========================================
    # LOAD WORKER STATISTICS
    # ==========================================

    def get_statistics(self):

        with closing(self.connect()) as connection:

            results = connection.execute("""
                SELECT COUNT(*)

                FROM live_analysis_results

                WHERE interval_minutes = ?
            """, (
                self.interval_minutes,
            )).fetchone()[0]

            alerts = connection.execute("""
                SELECT COUNT(*)

                FROM live_anomaly_alerts

                WHERE interval_minutes = ?
            """, (
                self.interval_minutes,
            )).fetchone()[0]

            unseen = connection.execute("""
                SELECT COUNT(*)

                FROM live_anomaly_alerts

                WHERE interval_minutes = ?

                  AND seen = 0
            """, (
                self.interval_minutes,
            )).fetchone()[0]

        return {

            "trained_applications": len(
                self.detector.models
            ),

            "interval_minutes": (
                self.interval_minutes
            ),

            "sensitivity": self.sensitivity,

            "analyzed_windows": results,

            "total_alerts": alerts,

            "unseen_alerts": unseen,

            "next_window": (
                self.load_next_window().isoformat()
            )
        }

    # ==========================================
    # CONTINUOUS LOCAL MONITORING
    # ==========================================

    def start(self):

        self.running = True

        print("\nLOGLENS LIVE ANALYSIS WORKER")

        print("=" * 60)

        print(
            "Trained applications:",
            len(self.detector.models)
        )

        print(
            "Monitoring interval:",
            self.interval_minutes,
            "minutes"
        )

        print("Sensitivity:", self.sensitivity)

        print("External AI requests: Disabled")

        print("Waiting for incoming logs...\n")

        last_status = None

        try:

            while self.running:

                try:

                    result = self.run_cycle()

                    patterns = result["patterns"]

                    analysis = result["analysis"]

                    status = analysis["status"]

                    if (

                        patterns["processed"] > 0

                        or analysis["results"] > 0

                        or analysis["alerts"] > 0

                        or status != last_status
                    ):

                        print(

                            f"[{self.now().isoformat()}] "

                            f"Logs: {patterns['processed']} | "

                            f"New patterns: "
                            f"{patterns['new_patterns']} | "

                            f"Analyzed: "
                            f"{analysis['results']} | "

                            f"Alerts: "
                            f"{analysis['alerts']} | "

                            f"{status}",

                            flush=True
                        )

                    last_status = status

                except Exception as error:

                    print(

                        "Analysis cycle failed:",

                        type(error).__name__,

                        str(error),

                        flush=True
                    )

                time.sleep(CHECK_INTERVAL_SECONDS)

        except KeyboardInterrupt:

            print("\nLive analysis worker stopped.")

        finally:

            self.running = False

    def stop(self):

        self.running = False


# ==========================================
# COMMAND LINE ENTRY POINT
# ==========================================

def main():

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--once",
        action="store_true"
    )

    parser.add_argument(
        "--interval",
        type=int,
        choices=[1, 5, 15],
        default=5
    )

    parser.add_argument(
        "--sensitivity",
        choices=["LOW", "MEDIUM", "HIGH"],
        default="MEDIUM"
    )

    arguments = parser.parse_args()

    worker = LiveAnalysisWorker(

        interval_minutes=arguments.interval,

        sensitivity=arguments.sensitivity
    )

    if arguments.once:

        print("\nANALYSIS CYCLE")

        print(worker.run_cycle())

        print("\nWORKER STATISTICS")

        print(worker.get_statistics())

    else:

        worker.start()


if __name__ == "__main__":

    main()
import sqlite3
import pandas as pd

from loglens.analysis.ip_tracker import track_suspicious_ips
from loglens.storage.database import DB_PATH
from loglens.security.heartbeat_monitor import HEARTBEAT_TIMEOUT


def analyze_root_cause(
    service,
    last_heartbeat,
    lookback_minutes=5
):

    heartbeat_time = pd.to_datetime(
        last_heartbeat,
        utc=True,
        errors="coerce"
    )

    if pd.isna(heartbeat_time):
        return {
            "service": service,
            "possible_cause": "Unknown",
            "error_count": 0,
            "evidence": [],
            "suspicious_ips": []
        }

    start_time = heartbeat_time - pd.Timedelta(
        minutes=lookback_minutes
    )

    end_time = heartbeat_time + pd.Timedelta(
        seconds=HEARTBEAT_TIMEOUT
    )

    with sqlite3.connect(DB_PATH) as connection:

        errors = pd.read_sql_query("""
            SELECT
                timestamp,
                level,
                component,
                message
            FROM live_log_entries
            WHERE component = ?
              AND UPPER(level) IN ('ERROR', 'CRITICAL')
              AND timestamp BETWEEN ? AND ?
            ORDER BY timestamp DESC, id DESC
        """, connection, params=(
            service,
            start_time.strftime("%Y-%m-%d %H:%M:%S"),
            end_time.strftime("%Y-%m-%d %H:%M:%S")
        ))

    if errors.empty:

        return {
            "service": service,
            "possible_cause": "Unknown",
            "error_count": 0,
            "evidence": [],
            "suspicious_ips": []
        }

    # Retrieve all matching error logs
    all_evidence = errors.to_dict(
        orient="records"
    )

    # Keep the five most recent logs for reporting
    evidence = all_evidence[:5]

    # Track suspicious IPs across all matching logs
    suspicious_ips = track_suspicious_ips(
        all_evidence
    )

    return {
        "service": service,
        "possible_cause": (
            "Recent service errors detected near the outage. "
            "The exact cause requires verification."
        ),
        "error_count": len(errors),
        "evidence": evidence,
        "suspicious_ips": suspicious_ips
    }
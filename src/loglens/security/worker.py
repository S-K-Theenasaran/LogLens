
import time
import sqlite3
import pandas as pd

from contextlib import closing

from loglens.storage.database import (
    DB_PATH,
    initialize_database,
    load_new_live_logs,
    load_recent_live_logs,
)

from loglens.security.detector import (
    detect_security_events,
    detect_brute_force,
)

from loglens.security.storage import (
    initialize_security_database,
    save_security_events,
    get_notification_start_time,
    get_grouping_start_id,
    load_ungrouped_security_events,
    load_pending_grouped_alerts,
    mark_grouped_alert_sent,
    load_pending_outage_alerts,
    mark_alert_sent,
)

from loglens.security.heartbeat_monitor import (
    initialize_heartbeat_monitor,
    check_backend_heartbeats,
)

from loglens.notifications.slack import (
    send_slack_alert,
)

from loglens.security.ip_watchlist import (
    initialize_ip_watchlist,
    update_ip_watchlist,
)

from loglens.security.incident_grouping import (
    initialize_incident_grouping,
    group_security_event,
)


# ==========================================
# WORKER SETTINGS
# ==========================================

BATCH_SIZE = 1000

GROUPING_BATCH_SIZE = 100

SECURITY_CONTEXT_SECONDS = 120


# ==========================================
# INITIALIZE PROCESSING CHECKPOINT
# ==========================================

def initialize_processing_state():

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS
            security_processing_state (

                setting_key TEXT PRIMARY KEY,

                setting_value INTEGER NOT NULL
            )
        """)

        connection.execute("""
            INSERT OR IGNORE INTO
            security_processing_state (

                setting_key,

                setting_value
            )

            VALUES ('last_processed_log_id', 0)
        """)


# ==========================================
# LOAD PROCESSING CHECKPOINT
# ==========================================

def get_last_processed_log_id():

    with sqlite3.connect(DB_PATH) as connection:

        result = connection.execute("""
            SELECT setting_value

            FROM security_processing_state

            WHERE setting_key =
                'last_processed_log_id'

        """).fetchone()

    return int(result[0]) if result else 0


# ==========================================
# SAVE PROCESSING CHECKPOINT
# ==========================================

def save_last_processed_log_id(log_id):

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            INSERT INTO security_processing_state (

                setting_key,

                setting_value
            )

            VALUES ('last_processed_log_id', ?)

            ON CONFLICT(setting_key) DO UPDATE SET

                setting_value = MAX(

                    security_processing_state.setting_value,

                    excluded.setting_value
                )

        """, (int(log_id),))


# ==========================================
# DETECT SAVED SAMPLE ERRORS
# ==========================================

def detect_sample_errors(new_logs, existing_events):

    if new_logs.empty:
        return pd.DataFrame()

    existing_ids = set()

    # Avoid duplicate incidents for logs
    # already detected by existing rules.

    if not existing_events.empty:

        for _, event in existing_events.iterrows():

            log_id = event.get("log_id")

            severity = str(
                event.get("severity", "")
            ).strip().upper()

            fingerprint = event.get(
                "error_fingerprint"
            )

            eligible = (
                severity in ("HIGH", "CRITICAL")
                or (
                    severity == "MEDIUM"
                    and pd.notna(fingerprint)
                    and bool(str(fingerprint).strip())
                )
            )

            if eligible and pd.notna(log_id):

                existing_ids.add(int(log_id))

    batch_ids = set(
        new_logs["id"].astype(int)
    )

    matched_events = []

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as conn:

        conn.row_factory = sqlite3.Row

        table_exists = conn.execute("""
            SELECT 1

            FROM sqlite_master

            WHERE type = 'table'

              AND name = 'dashboard_sample_errors'

        """).fetchone()

        if not table_exists:
            return pd.DataFrame()

        matches = conn.execute("""
            SELECT

                l.id AS log_id,

                l.timestamp,

                l.component,

                s.id AS sample_id,

                s.name AS sample_name

            FROM live_log_entries l

            JOIN dashboard_sample_errors s

                ON l.component = s.component

            WHERE l.id BETWEEN ? AND ?

              AND TRIM(s.sample_log) != ''

              AND datetime(l.timestamp) >=
                  datetime(s.created_at)

              AND UPPER(TRIM(l.level))
                  IN (
                      'WARNING',
                      'WARN',
                      'ERROR',
                      'CRITICAL'
                  )

              AND instr(
                  LOWER(l.message),
                  LOWER(s.sample_log)
              ) > 0

              AND NOT EXISTS (

                  SELECT 1

                  FROM security_events e

                  WHERE e.log_id = l.id

                    AND (

                        UPPER(TRIM(e.severity))
                            IN ('HIGH', 'CRITICAL')

                        OR (

                            UPPER(TRIM(e.severity))
                                = 'MEDIUM'

                            AND COALESCE(
                                TRIM(e.error_fingerprint),
                                ''
                            ) != ''
                        )
                    )
              )

            ORDER BY

                l.id,

                LENGTH(s.sample_log) DESC,

                s.id

        """, (
            min(batch_ids),
            max(batch_ids)
        )).fetchall()

    for match in matches:

        log_id = int(match["log_id"])

        if log_id not in batch_ids:
            continue

        if log_id in existing_ids:
            continue

        sample_id = int(match["sample_id"])

        matched_events.append({

            "timestamp": match["timestamp"],

            "component": match["component"],

            "source_ip": "",

            "event_type": "SAMPLE_ERROR_MATCH",

            "severity": "MEDIUM",

            "description": (
                "Incoming log matched a saved "
                "error example: "
                f"{match['sample_name']}. "
                "The underlying cause requires "
                "investigation."
            ),

            "failed_attempts": 0,

            "log_id": log_id,

            "error_fingerprint": (
                f"sample-error:{sample_id}"
            )

        })

        existing_ids.add(log_id)

    if matched_events:

        print(
            f"Sample error matches detected: "
            f"{len(matched_events)}",
            flush=True
        )

    return pd.DataFrame(matched_events)


# ==========================================
# PROCESS NEW SECURITY LOGS
# ==========================================

def process_new_logs(last_processed_id):

    new_logs = load_new_live_logs(
        last_processed_id,
        limit=BATCH_SIZE
    )

    if new_logs.empty:
        return last_processed_id

    latest_id = int(new_logs["id"].max())

    print(
        f"Processing {len(new_logs)} new logs "
        f"| IDs {new_logs['id'].min()}-{latest_id}",
        flush=True
    )

    # ======================================
    # UPDATE SUSPICIOUS IP WATCHLIST
    # ======================================

    new_ip_events = update_ip_watchlist(new_logs)

    if new_ip_events:

        print(
            f"New suspicious IP events: "
            f"{new_ip_events}",
            flush=True
        )

    # ======================================
    # DETECT SECURITY EVENTS
    # ======================================

    events = detect_security_events(new_logs)

    # ======================================
    # LOAD BRUTE-FORCE DETECTION CONTEXT
    # ======================================

    if last_processed_id > 0:

        context_logs = load_recent_live_logs(
            last_processed_id,
            seconds=SECURITY_CONTEXT_SECONDS
        )

        detection_logs = pd.concat(
            [context_logs, new_logs],
            ignore_index=True
        )

        detection_logs = (
            detection_logs
            .drop_duplicates(subset=["id"])
            .sort_values(["timestamp", "id"])
        )

    else:

        detection_logs = new_logs.copy()

    context_events = detect_security_events(
        detection_logs
    )

    threats = detect_brute_force(context_events)

    if not threats.empty:

        threats = threats.copy()

        threats["timestamp"] = pd.to_datetime(
            threats["timestamp"],
            errors="coerce",
            utc=True
        )

        new_timestamps = pd.to_datetime(
            new_logs["timestamp"],
            errors="coerce",
            utc=True
        )

        threats = threats[
            threats["timestamp"].between(
                new_timestamps.min(),
                new_timestamps.max()
            )
        ]

    # ======================================
    # COMBINE EXISTING DETECTIONS
    # ======================================

    combined = pd.concat(
        [events, threats],
        ignore_index=True
    )

    # ======================================
    # DETECT SAVED SAMPLE ERRORS
    # ======================================

    sample_events = detect_sample_errors(
        new_logs,
        combined
    )

    if not sample_events.empty:

        combined = pd.concat(
            [combined, sample_events],
            ignore_index=True
        )

    # ======================================
    # STORE DETECTED EVENTS
    # ======================================

    if not combined.empty:

        inserted = save_security_events(combined)

        if inserted:

            print(
                f"New security events stored: "
                f"{inserted}",
                flush=True
            )

    # ======================================
    # SAVE PROCESSING CHECKPOINT
    # ======================================

    save_last_processed_log_id(latest_id)

    return latest_id


# ==========================================
# PROCESS MACHINE LEARNING ALERTS
# ==========================================

def process_ml_alerts(last_processed_log_id):

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.row_factory = sqlite3.Row

        table_exists = conn.execute("""
            SELECT 1

            FROM sqlite_master

            WHERE type = 'table'

              AND name = 'live_anomaly_alerts'

        """).fetchone()

        if not table_exists:
            return

        # Avoid importing the entire
        # historical ML backlog.

        conn.execute("""
            INSERT OR IGNORE INTO security_processing_state (

                setting_key,

                setting_value
            )

            SELECT

                'last_processed_ml_alert_id',

                COALESCE(MAX(id), 0)

            FROM live_anomaly_alerts

            WHERE datetime(window_end) <
                  datetime('now', '-15 minutes')
        """)

        checkpoint = conn.execute("""
            SELECT setting_value

            FROM security_processing_state

            WHERE setting_key =
                'last_processed_ml_alert_id'

        """).fetchone()[0]

        alerts = conn.execute("""
            SELECT *

            FROM live_anomaly_alerts

            WHERE id > ?

            ORDER BY id

            LIMIT 100

        """, (checkpoint,)).fetchall()

    for alert in alerts:

        alert = dict(alert)

        with sqlite3.connect(
            DB_PATH,
            timeout=30
        ) as conn:

            latest_log_id = conn.execute("""
                SELECT MAX(id)

                FROM live_log_entries

                WHERE component = ?

                  AND datetime(timestamp) >=
                      datetime(?)

                  AND datetime(timestamp) <
                      datetime(?)

            """, (
                alert["component"],
                alert["window_start"],
                alert["window_end"]
            )).fetchone()[0]

            # Allow ordinary error detection
            # to complete first.

            if (
                latest_log_id is not None
                and latest_log_id > last_processed_log_id
            ):

                break

            existing_event = conn.execute("""
                SELECT e.id

                FROM security_events e

                WHERE e.component = ?

                  AND datetime(e.timestamp) >=
                      datetime(?)

                  AND datetime(e.timestamp) <
                      datetime(?)

                  AND e.event_type NOT IN (

                      'ML_ANOMALY',

                      'BACKEND_UNREACHABLE'
                  )

                  AND (

                      UPPER(e.severity)
                          IN ('HIGH', 'CRITICAL')

                      OR (

                          UPPER(e.severity) = 'MEDIUM'

                          AND e.error_fingerprint
                              IS NOT NULL
                      )
                  )

                LIMIT 1

            """, (
                alert["component"],
                alert["window_start"],
                alert["window_end"]
            )).fetchone()

        has_explicit_error = (

            existing_event is not None

            and (

                alert["error_count"] > 0

                or alert["critical_count"] > 0
            )
        )

        if (
            latest_log_id is not None
            and not has_explicit_error
        ):

            severity = str(
                alert["priority"]
            ).upper()

            if severity not in {"HIGH", "MEDIUM"}:

                severity = "MEDIUM"

            description = (
                f"Unusual activity detected in "
                f"{alert['component']} during a "
                f"{alert['interval_minutes']}-minute "
                f"monitoring window. "
                f"{alert['summary']} "
                "An application failure has not "
                "been confirmed."
            )

            event = pd.DataFrame([{

                "timestamp": alert["window_start"],

                "component": alert["component"],

                "source_ip": "",

                "event_type": "ML_ANOMALY",

                "severity": severity,

                "description": description,

                "failed_attempts": 0,

                "log_id": None,

                "error_fingerprint": (
                    f"ml-alert:{alert['id']}"
                )

            }])

            inserted = save_security_events(event)

            if inserted:

                print(
                    "ML anomaly forwarded for investigation "
                    f"| {alert['component']} "
                    f"| {severity}",
                    flush=True
                )

        elif has_explicit_error:

            print(
                "ML anomaly overlaps an existing "
                "application incident "
                f"| {alert['component']}",
                flush=True
            )

        # Advance only after successful processing.

        with sqlite3.connect(
            DB_PATH,
            timeout=30
        ) as conn:

            conn.execute("""
                UPDATE security_processing_state

                SET setting_value =
                    MAX(setting_value, ?)

                WHERE setting_key =
                    'last_processed_ml_alert_id'

            """, (alert["id"],))


# ==========================================
# PROCESS UNGROUPED SECURITY INCIDENTS
# ==========================================

def process_incident_groups(grouping_start_id):

    pending = load_ungrouped_security_events(
        start_id=grouping_start_id,
        limit=GROUPING_BATCH_SIZE
    )

    if pending.empty:
        return

    created = 0

    updated = 0

    for _, event in pending.iterrows():

        incident_id, is_new = group_security_event(
            event.to_dict()
        )

        if incident_id is None:
            continue

        if is_new:

            created += 1

            print(
                f"New incident group #{incident_id} | "
                f"{event['severity']} | "
                f"{event['component']} | "
                f"{event['event_type']}",
                flush=True
            )

        else:

            updated += 1

            print(
                f"Incident group #{incident_id} updated | "
                f"{event['severity']} | "
                f"{event['component']} | "
                f"{event['event_type']}",
                flush=True
            )

    if created or updated:

        print(
            f"Incident grouping complete | "
            f"Created: {created} | "
            f"Updated: {updated}",
            flush=True
        )


# ==========================================
# PROCESS GROUPED SLACK NOTIFICATIONS
# ==========================================

def process_grouped_notifications(notify_after):

    pending = load_pending_grouped_alerts(
        notify_after,
        limit=10
    )

    if pending.empty:
        return

    for _, incident in pending.iterrows():

        severity = str(
            incident["severity"]
        ).strip().upper()

        if severity not in {"HIGH", "CRITICAL"}:

            continue

        try:

            alert = incident.to_dict()

            alert["source_ip"] = ""

            alert["failed_attempts"] = 0

            alert["description"] = (

                f"{incident['description']}\n"

                f"Incident group: #{incident['id']}\n"

                f"Recorded occurrences: "
                f"{incident['event_count']}\n"

                f"First seen: {incident['first_seen']}\n"

                f"Last seen: {incident['last_seen']}"
            )

            delivered = send_slack_alert(alert)

            if delivered:

                mark_grouped_alert_sent(
                    incident["id"]
                )

                print(
                    f"Grouped notification delivered | "
                    f"Incident #{incident['id']} | "
                    f"{severity} | "
                    f"{incident['component']}",
                    flush=True
                )

            else:

                print(
                    f"Grouped notification pending | "
                    f"Incident #{incident['id']}",
                    flush=True
                )

                break

        except Exception as error:

            print(
                f"Grouped notification error: "
                f"{type(error).__name__}",
                flush=True
            )

            break


# ==========================================
# PROCESS INDIVIDUAL OUTAGE NOTIFICATIONS
# ==========================================

def process_outage_notifications(notify_after):

    pending = load_pending_outage_alerts(
        notify_after,
        limit=10
    )

    if pending.empty:
        return

    for _, event in pending.iterrows():

        severity = str(
            event["severity"]
        ).strip().upper()

        if severity not in {"HIGH", "CRITICAL"}:

            continue

        try:

            delivered = send_slack_alert(
                event.to_dict()
            )

            if delivered:

                mark_alert_sent(event["id"])

                print(
                    f"Outage notification delivered | "
                    f"{severity} | "
                    f"{event['component']}",
                    flush=True
                )

            else:

                print(
                    f"Outage notification pending | "
                    f"{event['component']}",
                    flush=True
                )

                break

        except Exception as error:

            print(
                f"Outage notification error: "
                f"{type(error).__name__}",
                flush=True
            )

            break


# ==========================================
# PROCESS PRE-MIGRATION PENDING ALERTS
# ==========================================

def process_legacy_notifications(
    notify_after,
    grouping_start_id
):

    with sqlite3.connect(DB_PATH) as connection:

        pending = pd.read_sql_query("""
            SELECT *

            FROM security_events

            WHERE id <= ?

              AND UPPER(severity)
                  IN ('HIGH', 'CRITICAL')

              AND slack_sent = 0

              AND timestamp >= ?

              AND event_type != 'BACKEND_UNREACHABLE'

            ORDER BY timestamp ASC, id ASC

            LIMIT 10

        """, connection, params=(

            int(grouping_start_id),

            notify_after

        ))

    for _, event in pending.iterrows():

        try:

            if send_slack_alert(event.to_dict()):

                mark_alert_sent(event["id"])

                print(
                    f"Legacy notification delivered | "
                    f"{event['id']}",
                    flush=True
                )

            else:

                break

        except Exception as error:

            print(
                f"Legacy notification error: "
                f"{type(error).__name__}",
                flush=True
            )

            break


# ==========================================
# START SECURITY WORKER
# ==========================================

def start_security_worker(poll_interval=5):

    initialize_database()

    initialize_security_database()

    initialize_heartbeat_monitor()

    initialize_ip_watchlist()

    initialize_incident_grouping()

    initialize_processing_state()

    notify_after = get_notification_start_time()

    grouping_start_id = get_grouping_start_id()

    last_processed_id = get_last_processed_log_id()

    print("=" * 60)

    print("LogLens security monitoring started.")

    print("=" * 60)

    print("Incremental log processing enabled.")

    print("Persistent processing checkpoint enabled.")

    print("Backend heartbeat monitoring enabled.")

    print("Suspicious IPv4 and IPv6 tracking enabled.")

    print("Persistent incident grouping enabled.")

    print("Grouped Slack notifications enabled.")

    print("Separate backend outage notifications enabled.")

    print("Machine learning alert integration enabled.")

    print("Saved sample error detection enabled.")

    print("Notification severity: HIGH and CRITICAL only.")

    print(f"Batch size: {BATCH_SIZE}")

    print(f"Last processed log ID: {last_processed_id}")

    print(f"Grouping start ID: {grouping_start_id}")

    print("=" * 60)

    try:

        while True:

            try:

                # ==================================
                # CHECK BACKEND HEALTH
                # ==================================

                check_backend_heartbeats()

                # ==================================
                # PROCESS INCOMING LOGS
                # ==================================

                last_processed_id = process_new_logs(
                    last_processed_id
                )

                # ==================================
                # PROCESS ML ALERTS
                # ==================================

                process_ml_alerts(
                    last_processed_id
                )

                # ==================================
                # GROUP DETECTED INCIDENTS
                # ==================================

                process_incident_groups(
                    grouping_start_id
                )

                # ==================================
                # PROCESS LEGACY NOTIFICATIONS
                # ==================================

                process_legacy_notifications(
                    notify_after,
                    grouping_start_id
                )

                # ==================================
                # PROCESS OUTAGE NOTIFICATIONS
                # ==================================

                process_outage_notifications(
                    notify_after
                )

                # ==================================
                # PROCESS GROUPED NOTIFICATIONS
                # ==================================

                process_grouped_notifications(
                    notify_after
                )

            except Exception as error:

                print(
                    f"Security monitoring error: {error}",
                    flush=True
                )

            time.sleep(poll_interval)

    except KeyboardInterrupt:

        print("Security monitoring stopped.")

        print(
            f"Last processed log ID: "
            f"{get_last_processed_log_id()}"
        )


# ==========================================
# ENTRY POINT
# ==========================================

if __name__ == "__main__":

    start_security_worker()

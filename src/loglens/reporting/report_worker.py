import time
import sqlite3

import pandas as pd

from loglens.storage.database import DB_PATH

from loglens.reporting.groq_reporter import (
    generate_incident_report,
)

from loglens.reporting.report_storage import (
    initialize_report_database,
    load_incident_report,
    save_incident_report,
    generate_report_key,
)

from loglens.security.storage import (
    initialize_security_database,
    get_grouping_start_id,
)

from loglens.security.incident_grouping import (
    initialize_incident_grouping,
)

from loglens.security.heartbeat_monitor import (
    initialize_heartbeat_monitor,
    load_backend_status,
)


LATEST_INCIDENT_LIMIT = 10

REPORT_BATCH_LIMIT = 10

RETRY_DELAY = 60

retry_after = {}


# ==========================================
# LOAD PERSISTENT REPORTING CHECKPOINT
# ==========================================

def get_reporting_start_id():

    with sqlite3.connect(DB_PATH) as connection:

        result = connection.execute("""
            SELECT setting_value
            FROM reporting_settings
            WHERE setting_key = 'reporting_start_id'
        """).fetchone()

    if result is None:

        raise RuntimeError(
            "Reporting checkpoint is not configured."
        )

    return int(result[0])


# ==========================================
# CREATE STABLE GROUPED INCIDENT IDENTITY
# ==========================================

def build_grouped_incident(group):

    return {
        "incident_group_id": int(group["id"]),

        "event_type": str(
            group["event_type"]
        ),

        "severity": str(
            group["severity"]
        ).strip().upper(),

        "affected_service": str(
            group["component"]
        ),

        "first_seen": str(
            group["first_seen"]
        )
    }


# ==========================================
# COLLECT GROUPED INCIDENTS
# ==========================================

def collect_grouped_incidents():

    with sqlite3.connect(DB_PATH) as connection:

        groups = pd.read_sql_query("""
            SELECT *
            FROM grouped_incidents

            WHERE UPPER(TRIM(severity))
                IN ('HIGH', 'CRITICAL')

            ORDER BY id ASC

        """, connection)

    incidents = []

    for _, group in groups.iterrows():

        incidents.append(
            build_grouped_incident(group)
        )

    return incidents


# ==========================================
# COLLECT GROUPED INCIDENT EVIDENCE
# ==========================================

def collect_grouped_evidence(incident_id):

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        group = connection.execute("""
            SELECT
                event_count,
                first_seen,
                last_seen

            FROM grouped_incidents

            WHERE id = ?

        """, (int(incident_id),)).fetchone()

        if group is None:
            return {}

        statistics = connection.execute("""
            SELECT
                COALESCE(MAX(e.failed_attempts), 0)
                    AS failed_attempts,

                COUNT(DISTINCT CASE
                    WHEN e.source_ip != ''
                    THEN e.source_ip
                END) AS distinct_source_count

            FROM security_events e

            JOIN grouped_incident_events g
                ON e.id = g.event_id

            WHERE g.incident_id = ?

        """, (int(incident_id),)).fetchone()

    return {
        "recorded_occurrences": int(
            group["event_count"]
        ),

        "last_seen": str(
            group["last_seen"]
        ),

        "failed_attempts": int(
            statistics["failed_attempts"]
        ),

        "distinct_source_count": int(
            statistics["distinct_source_count"]
        )
    }


# ==========================================
# COLLECT LEGACY INDIVIDUAL INCIDENTS
# ==========================================

def collect_legacy_incidents():

    start_id = get_reporting_start_id()

    grouping_start_id = get_grouping_start_id()

    with sqlite3.connect(DB_PATH) as connection:

        recent_events = pd.read_sql_query("""
            SELECT *
            FROM security_events

            WHERE id <= ?

              AND UPPER(TRIM(severity))
                  IN ('HIGH', 'CRITICAL')

              AND event_type !=
                  'BACKEND_UNREACHABLE'

              AND datetime(timestamp) IS NOT NULL

            ORDER BY timestamp DESC, id DESC

            LIMIT ?

        """, connection, params=(
            grouping_start_id,
            LATEST_INCIDENT_LIMIT
        ))

        new_events = pd.read_sql_query("""
            SELECT *
            FROM security_events

            WHERE id > ?
              AND id <= ?

              AND UPPER(TRIM(severity))
                  IN ('HIGH', 'CRITICAL')

              AND event_type !=
                  'BACKEND_UNREACHABLE'

              AND datetime(timestamp) IS NOT NULL

            ORDER BY id ASC

        """, connection, params=(
            start_id,
            grouping_start_id
        ))

    events = pd.concat(
        [recent_events, new_events],
        ignore_index=True
    )

    if events.empty:
        return []

    events = events.drop_duplicates(
        subset=["id"]
    )

    events["timestamp"] = pd.to_datetime(
        events["timestamp"],
        errors="coerce",
        utc=True
    )

    events = events.dropna(
        subset=["timestamp"]
    )

    incidents = []

    for _, event in events.iterrows():

        incident = {

            "event_type": str(
                event["event_type"]
            ),

            "severity": str(
                event["severity"]
            ).strip().upper(),

            "affected_service": str(
                event.get("component", "Unknown")
            ),

            "timestamp": str(
                event["timestamp"]
            )
        }

        attempts = event.get("failed_attempts")

        if pd.notna(attempts):

            incident["failed_attempts"] = int(
                attempts
            )

        incidents.append(incident)

    return incidents


# ==========================================
# COLLECT ACTIVE SERVICE DISRUPTIONS
# ==========================================

def collect_service_disruptions():

    backends = load_backend_status()

    if backends.empty:
        return []

    offline = backends[
        backends["status"]
        .astype(str)
        .str.upper() == "UNREACHABLE"
    ].copy()

    offline["last_heartbeat"] = pd.to_datetime(
        offline["last_heartbeat"],
        errors="coerce",
        utc=True
    )

    offline = offline.sort_values(
        "last_heartbeat",
        ascending=False,
        na_position="last"
    )

    incidents = []

    for _, service in offline.iterrows():

        incidents.append({

            "event_type": "BACKEND_UNREACHABLE",

            "affected_service": str(
                service["service"]
            ),

            "severity": "HIGH",

            "confirmed_cause": "Unknown",

            "last_heartbeat": str(
                service["last_heartbeat"]
            ),

            "description": (
                "The service stopped sending "
                "expected health updates."
            )
        })

    return incidents


# ==========================================
# GENERATE AND STORE AI REPORTS
# ==========================================

def process_incident_reports():

    incidents = (
        collect_service_disruptions()
        + collect_grouped_incidents()
        + collect_legacy_incidents()
    )

    processed = 0

    for incident in incidents:

        if processed >= REPORT_BATCH_LIMIT:
            break

        report_key = generate_report_key(
            incident
        )

        # Reuse permanently stored reports.

        existing = load_incident_report(
            incident
        )

        if existing is not None:

            retry_after.pop(
                report_key, None
            )

            continue

        # Avoid immediately retrying failures.

        if time.monotonic() < retry_after.get(
            report_key, 0
        ):
            continue

        processed += 1

        group_id = incident.get(
            "incident_group_id"
        )

        try:

            # Keep the report identity stable.
            # Additional evidence is only sent
            # for analysis, not used as a cache key.

            analysis_payload = incident.copy()

            if group_id is not None:

                evidence = collect_grouped_evidence(
                    group_id
                )

                analysis_payload.update(
                    evidence
                )

                print(
                    f"Generating grouped report: "
                    f"Incident #{group_id} | "
                    f"{incident['severity']} | "
                    f"{incident['affected_service']}",
                    flush=True
                )

            else:

                print(
                    f"Generating report: "
                    f"{incident['severity']} | "
                    f"{incident['affected_service']} | "
                    f"{incident['event_type']}",
                    flush=True
                )

            report = generate_incident_report(
                analysis_payload
            )

            summary = str(
                report.get("summary", "")
            )

            if (
                "The AI-generated report is currently unavailable."
                in summary
            ):

                retry_after[report_key] = (
                    time.monotonic()
                    + RETRY_DELAY
                )

                print(
                    "AI report unavailable. "
                    "Retry scheduled.",
                    flush=True
                )

                continue

            # Save using the original stable identity.

            save_incident_report(
                incident,
                report
            )

            retry_after.pop(
                report_key, None
            )

            if group_id is not None:

                print(
                    f"Grouped AI report saved: "
                    f"Incident #{group_id} | "
                    f"{incident['affected_service']} | "
                    f"{incident['event_type']}",
                    flush=True
                )

            else:

                print(
                    f"AI report saved: "
                    f"{incident['affected_service']} | "
                    f"{incident['event_type']}",
                    flush=True
                )

        except Exception as error:

            retry_after[report_key] = (
                time.monotonic()
                + RETRY_DELAY
            )

            print(
                f"Report generation failed: "
                f"{type(error).__name__}",
                flush=True
            )


# ==========================================
# START AI REPORTING WORKER
# ==========================================

def start_report_worker(poll_interval=10):

    initialize_security_database()

    initialize_heartbeat_monitor()

    initialize_incident_grouping()

    initialize_report_database()

    start_id = get_reporting_start_id()

    grouping_start_id = get_grouping_start_id()

    print("LogLens AI reporting worker started.")

    print("Persistent AI report storage enabled.")

    print("Grouped incident reporting enabled.")

    print("Stable incident report identity enabled.")

    print("Previously saved reports will be reused.")

    print("Individual IP addresses excluded from AI requests.")

    print("Separate backend outage reporting enabled.")

    print(f"Reporting checkpoint: {start_id}")

    print(f"Grouping checkpoint: {grouping_start_id}")

    print(f"Report batch limit: {REPORT_BATCH_LIMIT}")

    try:

        while True:

            try:

                process_incident_reports()

            except Exception as error:

                print(
                    f"Reporting worker error: {error}",
                    flush=True
                )

            time.sleep(poll_interval)

    except KeyboardInterrupt:

        print("AI reporting worker stopped.")


if __name__ == "__main__":
    start_report_worker()
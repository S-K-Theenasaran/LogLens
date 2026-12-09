import sqlite3

from contextlib import closing

from loglens.storage.database import DB_PATH

from loglens.security.heartbeat_monitor import (
    initialize_heartbeat_monitor
)


def import_historical_outages():

    initialize_heartbeat_monitor()

    statistics = {
        "discovered": 0,
        "imported": 0,
        "already_imported": 0
    }

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        connection.row_factory = sqlite3.Row

        with connection:

            connection.execute("BEGIN IMMEDIATE")

            events = connection.execute("""
                SELECT id, timestamp, component, description
                FROM security_events
                WHERE event_type = 'BACKEND_UNREACHABLE'
                ORDER BY timestamp ASC, id ASC
            """).fetchall()

            statistics["discovered"] = len(events)

            for event in events:

                existing = connection.execute("""
                    SELECT id
                    FROM backend_outage_history
                    WHERE outage_event_id = ?
                """, (event["id"],)).fetchone()

                if existing:
                    statistics["already_imported"] += 1
                    continue

                heartbeat = connection.execute("""
                    SELECT timestamp
                    FROM live_log_entries
                    WHERE component = ?
                      AND message = 'Backend heartbeat'
                      AND datetime(timestamp) <= datetime(?)
                    ORDER BY datetime(timestamp) DESC, id DESC
                    LIMIT 1
                """, (
                    event["component"],
                    event["timestamp"]
                )).fetchone()

                last_heartbeat = (
                    heartbeat[0]
                    if heartbeat and heartbeat[0]
                    else "UNKNOWN"
                )

                connection.execute("""
                    INSERT INTO backend_outage_history (
                        service,
                        outage_event_id,
                        detected_at,
                        last_heartbeat,
                        recovered_at,
                        recovery_heartbeat,
                        duration_seconds,
                        status,
                        reason,
                        root_cause_confirmed
                    )
                    VALUES (
                        ?, ?, ?, ?,
                        NULL, NULL, NULL,
                        'HISTORICAL', ?, 0
                    )
                """, (
                    event["component"],
                    event["id"],
                    event["timestamp"],
                    last_heartbeat,
                    event["description"]
                ))

                statistics["imported"] += 1

    return statistics


def build_outage_report(outage):

    service = outage["service"]
    status = outage["status"]

    recovered = status == "RECOVERED"

    summary = (
        f"LogLens detected a missing heartbeat "
        f"from the {service} service."
    )

    if recovered:

        summary += (
            " Heartbeat communication was subsequently restored."
        )

    elif status == "HISTORICAL":

        summary += (
            " The historical recovery time is unknown."
        )

    else:

        summary += (
            " Current application availability "
            "requires confirmation."
        )

    return {

        "outage_id": outage["id"],

        "incident_type": "BACKEND_UNREACHABLE",

        "title": f"{service} Heartbeat Missing",

        "affected_service": service,

        "severity": "HIGH",

        "status": status,

        "error_summary": summary,

        "error_explanation": (
            "The monitoring system did not receive "
            "an expected heartbeat. This may indicate "
            "an application failure, network interruption "
            "or heartbeat delivery problem."
        ),

        "impact": (
            "Application availability cannot be "
            "confirmed from heartbeat evidence alone."
        ),

        "detected_at": outage["detected_at"],

        "last_heartbeat": outage["last_heartbeat"],

        "recovered_at": outage.get("recovered_at"),

        "duration_seconds": outage.get("duration_seconds"),

        "probable_causes": [
            "The application process may have stopped.",
            "Network communication may be interrupted.",
            "Heartbeat publishing or delivery may have failed."
        ],

        "recommended_actions": [
            {
                "number": 1,
                "action": "Check application availability",
                "explanation": (
                    f"Confirm that the {service} application "
                    "is running and responding to requests."
                )
            },
            {
                "number": 2,
                "action": "Verify network connectivity",
                "explanation": (
                    "Check communication between the application "
                    "and monitoring infrastructure."
                )
            },
            {
                "number": 3,
                "action": "Inspect heartbeat delivery",
                "explanation": (
                    "Confirm that the application generates "
                    "heartbeat messages and that they reach LogLens."
                )
            },
            {
                "number": 4,
                "action": "Restore the affected component",
                "explanation": (
                    "Apply the appropriate corrective action "
                    "after identifying the failed component. "
                    "Obtain approval before restarting services."
                )
            }
        ],

        "verification_steps": [
            "Confirm that fresh heartbeat messages arrive.",
            "Verify that heartbeat communication remains stable.",
            "Independently test normal application functionality."
        ],

        "root_cause_confirmed": False,

        "heartbeat_recovered": recovered,

        "application_recovery_verified": False,

        "requires_human_approval": True,

        "execution_authorized": False,

        "report_source": "LOCAL"
    }


def load_outage_reports(limit=100):

    limit = max(1, min(int(limit), 1000))

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM backend_outage_history
            ORDER BY detected_at DESC, id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [
        build_outage_report(dict(row))
        for row in rows
    ]


if __name__ == "__main__":

    statistics = import_historical_outages()

    print("\nHISTORICAL OUTAGE MIGRATION")
    print("=" * 60)

    for key, value in statistics.items():
        print(f"{key}: {value}")

    print("\nHistorical outage migration complete.")
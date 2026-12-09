from loglens.reporting.report_storage import (
    database_connection
)


AUTOMATIC_SEVERITIES = {
    "MEDIUM",
    "HIGH",
    "CRITICAL"
}


# ==========================================
# INITIALIZE REPORTING POLICY
# ==========================================

def initialize_report_policy():

    with database_connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        connection.execute("""
            CREATE TABLE IF NOT EXISTS report_policy_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value INTEGER NOT NULL
            )
        """)

        latest_incident = connection.execute("""
            SELECT COALESCE(MAX(id), 0)
            FROM grouped_incidents
        """).fetchone()[0]

        latest_event = connection.execute("""
            SELECT COALESCE(MAX(id), 0)
            FROM security_events
        """).fetchone()[0]

        settings = [
            (
                "historical_incident_cutoff",
                latest_incident
            ),
            (
                "historical_event_cutoff",
                latest_event
            )
        ]

        connection.executemany("""
            INSERT OR IGNORE INTO report_policy_settings (
                setting_key,
                setting_value
            )
            VALUES (?, ?)
        """, settings)


# ==========================================
# LOAD POLICY SETTINGS
# ==========================================

def get_policy_setting(key):

    with database_connection() as connection:

        row = connection.execute("""
            SELECT setting_value
            FROM report_policy_settings
            WHERE setting_key = ?
        """, (key,)).fetchone()

    if row is None:

        raise RuntimeError(
            f"Missing reporting policy setting: {key}"
        )

    return int(row[0])


def get_historical_cutoff():

    return get_policy_setting(
        "historical_incident_cutoff"
    )


def get_historical_event_cutoff():

    return get_policy_setting(
        "historical_event_cutoff"
    )


# ==========================================
# CHECK FOR NEW INCIDENT OCCURRENCES
# ==========================================

def has_new_incident_events(incident_id):

    event_cutoff = get_historical_event_cutoff()

    with database_connection() as connection:

        row = connection.execute("""
            SELECT 1

            FROM grouped_incident_events

            WHERE incident_id = ?

              AND event_id > ?

            LIMIT 1

        """, (
            int(incident_id),
            event_cutoff
        )).fetchone()

    return row is not None


# ==========================================
# EVALUATE REPORTING POLICY
# ==========================================

def evaluate_report_policy(
    incident_id,
    severity,
    event_type=None,
    manual_request=False
):

    incident_id = int(incident_id)

    severity = str(severity).strip().upper()

    historical = (
        incident_id <= get_historical_cutoff()
    )

    new_activity = (
        not historical
        or has_new_incident_events(incident_id)
    )

    result = {
        "historical": historical,
        "new_activity": new_activity
    }

    if event_type == "BACKEND_UNREACHABLE":

        return {
            **result,
            "allow_ai": False,
            "policy": "LOCAL_OUTAGE_REPORT"
        }

    if manual_request:

        return {
            **result,
            "allow_ai": True,
            "policy": "MANUAL_REPORT_REQUEST"
        }

    if severity not in AUTOMATIC_SEVERITIES:

        return {
            **result,
            "allow_ai": False,
            "policy": "LOCAL_REPORT_ONLY"
        }

    if historical and not new_activity:

        return {
            **result,
            "allow_ai": False,
            "policy": "HISTORICAL_ON_DEMAND"
        }

    return {
        **result,
        "allow_ai": True,
        "policy": "AUTOMATIC_REPORT"
    }


# ==========================================
# REPORTING POLICY STATUS
# ==========================================

def get_report_policy_status():

    incident_cutoff = get_historical_cutoff()

    event_cutoff = get_historical_event_cutoff()

    with database_connection() as connection:

        historical = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incidents
            WHERE id <= ?
        """, (incident_cutoff,)).fetchone()[0]

        new_incidents = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incidents
            WHERE id > ?
        """, (incident_cutoff,)).fetchone()[0]

        updated_historical = connection.execute("""
            SELECT COUNT(DISTINCT incident_id)

            FROM grouped_incident_events

            WHERE incident_id <= ?

              AND event_id > ?

        """, (
            incident_cutoff,
            event_cutoff
        )).fetchone()[0]

    return {
        "historical_cutoff": incident_cutoff,
        "historical_event_cutoff": event_cutoff,
        "historical_incidents": historical,
        "new_incidents": new_incidents,
        "historical_incidents_with_new_activity": (
            updated_historical
        )
    }


# ==========================================
# ENTRY POINT
# ==========================================

if __name__ == "__main__":

    initialize_report_policy()

    print("\nREPORTING POLICY INITIALIZED")
    print("=" * 60)

    for key, value in get_report_policy_status().items():

        print(f"{key}: {value}")
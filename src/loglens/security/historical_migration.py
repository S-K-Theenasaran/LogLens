import sqlite3
import logging
import argparse

from contextlib import closing

from loglens.storage.database import DB_PATH

from loglens.security.incident_grouping import (
    initialize_incident_grouping,
    group_security_event
)


logger = logging.getLogger(__name__)

BATCH_SIZE = 100


# ==========================================
# LOAD UNGROUPED HISTORICAL EVENTS
# ==========================================

def load_historical_events():

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT e.*

            FROM security_events e

            WHERE UPPER(e.severity) IN (
                'MEDIUM',
                'HIGH',
                'CRITICAL'
            )

            AND e.event_type != 'BACKEND_UNREACHABLE'

            AND NOT EXISTS (

                SELECT 1

                FROM grouped_incident_events g

                WHERE g.event_id = e.id
            )

            ORDER BY e.timestamp ASC, e.id ASC

        """).fetchall()

    return [
        dict(row)
        for row in rows
    ]


# ==========================================
# SUPPRESS HISTORICAL GROUP NOTIFICATIONS
# ==========================================

def suppress_historical_notification(incident_id):

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        with connection:

            connection.execute("""
                UPDATE grouped_incidents

                SET slack_sent = 1

                WHERE id = ?

            """, (incident_id,))


# ==========================================
# COUNT GROUPED INCIDENTS
# ==========================================

def count_grouped_incidents():

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        result = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incidents
        """).fetchone()

    return int(result[0])


# ==========================================
# MIGRATE HISTORICAL INCIDENTS
# ==========================================

def migrate_historical_incidents(dry_run=True):

    if not dry_run:

        initialize_incident_grouping()

    events = load_historical_events()

    statistics = {
        "discovered": len(events),
        "processed": 0,
        "created": 0,
        "updated": 0,
        "skipped": 0,
        "failed": 0,
        "notifications_suppressed": 0
    }

    groups_before = count_grouped_incidents()

    if dry_run:

        return {
            **statistics,
            "mode": "DRY_RUN",
            "existing_groups": groups_before
        }

    print(
        f"\nHistorical events discovered: {len(events)}",
        flush=True
    )

    for index, event in enumerate(
        events,
        start=1
    ):

        try:

            incident_id, is_new = (
                group_security_event(event)
            )

            if incident_id is None:

                statistics["skipped"] += 1

                continue

            statistics["processed"] += 1

            if is_new:

                statistics["created"] += 1

                # Do not send new Slack alerts
                # for newly imported historical groups.

                suppress_historical_notification(
                    incident_id
                )

                statistics[
                    "notifications_suppressed"
                ] += 1

            else:

                statistics["updated"] += 1

        except Exception as error:

            statistics["failed"] += 1

            logger.warning(
                "Historical migration failed | "
                "Event: %s | Error: %s",

                event["id"],

                type(error).__name__
            )

        if index % BATCH_SIZE == 0:

            print(
                f"Migration progress: "
                f"{index}/{len(events)}",
                flush=True
            )

    groups_after = count_grouped_incidents()

    return {
        **statistics,

        "mode": "MIGRATION",

        "groups_before": groups_before,

        "groups_after": groups_after,

        "new_groups": (
            groups_after - groups_before
        )
    }


# ==========================================
# VERIFY MIGRATION
# ==========================================

def verify_historical_migration():

    remaining = load_historical_events()

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        linked_events = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incident_events
        """).fetchone()[0]

        grouped_incidents = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incidents
        """).fetchone()[0]

    return {
        "remaining_ungrouped": len(remaining),
        "linked_events": linked_events,
        "grouped_incidents": grouped_incidents
    }


# ==========================================
# COMMAND LINE ENTRY POINT
# ==========================================

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="LogLens historical incident migration"
    )

    parser.add_argument(
        "--apply",
        action="store_true",
        help="Apply historical incident migration"
    )

    args = parser.parse_args()

    statistics = migrate_historical_incidents(
        dry_run=not args.apply
    )

    print("\nHISTORICAL INCIDENT MIGRATION")
    print("=" * 60)

    for key, value in statistics.items():

        print(f"{key}: {value}")

    if args.apply:

        verification = verify_historical_migration()

        print("\nMIGRATION VERIFICATION")
        print("=" * 60)

        for key, value in verification.items():

            print(f"{key}: {value}")

    else:

        print("\nDry run completed.")
        print("No incident records modified.")

    print("\nNo external AI requests made.")
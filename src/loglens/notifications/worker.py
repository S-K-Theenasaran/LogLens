import os
import time
import sqlite3

from loglens.storage.database import DB_PATH

from loglens.security.storage import (
    initialize_security_database,
)

from loglens.notifications.slack import (
    send_slack_alert,
)


def initialize_notification_worker():

    initialize_security_database()

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS notification_state (
                name TEXT PRIMARY KEY,
                value INTEGER NOT NULL
            )
        """)

        connection.execute("""
            INSERT OR IGNORE INTO notification_state
            (name, value)
            SELECT
                'initial_event_id',
                COALESCE(MAX(id), 0)
            FROM security_events
        """)


def load_pending_alerts():

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM security_events
            WHERE severity IN ('HIGH', 'CRITICAL')
            AND slack_sent = 0
            AND id > (
                SELECT value
                FROM notification_state
                WHERE name = 'initial_event_id'
            )
            ORDER BY id ASC
            LIMIT 20
        """).fetchall()

    return [dict(row) for row in rows]


def mark_alert_sent(event_id):

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            UPDATE security_events
            SET slack_sent = 1
            WHERE id = ?
        """, (event_id,))


def start_notification_worker(poll_interval=10):

    if not os.getenv("SLACK_WEBHOOK_URL"):
        print("Slack webhook is not configured.")
        return

    initialize_notification_worker()

    print("LogLens notification worker started.")
    print("Slack alerts: HIGH and CRITICAL only.")

    try:

        while True:

            alerts = load_pending_alerts()

            for event in alerts:

                delivered = send_slack_alert(event)

                if delivered:
                    mark_alert_sent(event["id"])

                    print(
                        f"Notification recorded: "
                        f"Event {event['id']}"
                    )

                else:
                    print("Delivery failed. Will retry.")
                    break

            time.sleep(poll_interval)

    except KeyboardInterrupt:
        print("Notification worker stopped.")


if __name__ == "__main__":
    start_notification_worker()
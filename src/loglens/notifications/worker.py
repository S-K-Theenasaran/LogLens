import os
import time
import sqlite3
import json

from loglens.storage.database import DB_PATH

from loglens.security.storage import (
    initialize_security_database,
)

from loglens.notifications.slack import (
    send_slack_alert,
)


COOLDOWN_SECONDS = 300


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
            CREATE TABLE IF NOT EXISTS alert_cooldowns (
                alert_key TEXT PRIMARY KEY,
                last_sent REAL NOT NULL
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS suppressed_alerts (
                event_id INTEGER PRIMARY KEY,
                suppressed_at REAL NOT NULL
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


def get_alert_key(event):

    return json.dumps([
        event["component"],
        event["event_type"],
        event["severity"],
        event.get("source_ip") or "",
    ])


def is_in_cooldown(event):

    alert_key = get_alert_key(event)

    with sqlite3.connect(DB_PATH) as connection:

        row = connection.execute("""
            SELECT last_sent
            FROM alert_cooldowns
            WHERE alert_key = ?
        """, (alert_key,)).fetchone()

    if row is None:
        return False

    return time.time() - row[0] < COOLDOWN_SECONDS


def load_pending_alerts():

    with sqlite3.connect(DB_PATH) as connection:

        connection.row_factory = sqlite3.Row

        rows = connection.execute("""
            SELECT *
            FROM security_events
            WHERE severity IN ('HIGH', 'CRITICAL')
            AND slack_sent = 0
            AND id NOT IN (
                SELECT event_id FROM suppressed_alerts
            )
            AND id > (
                SELECT value
                FROM notification_state
                WHERE name = 'initial_event_id'
            )
            ORDER BY id ASC
            LIMIT 20
        """).fetchall()

    return [dict(row) for row in rows]


def mark_alert_suppressed(event_id):

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            INSERT OR IGNORE INTO suppressed_alerts
            (event_id, suppressed_at)
            VALUES (?, ?)
        """, (event_id, time.time()))


def mark_alert_sent(event):

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            UPDATE security_events
            SET slack_sent = 1
            WHERE id = ?
        """, (event["id"],))

        connection.execute("""
            INSERT INTO alert_cooldowns
            (alert_key, last_sent)
            VALUES (?, ?)
            ON CONFLICT(alert_key) DO UPDATE SET
                last_sent = excluded.last_sent
        """, (
            get_alert_key(event),
            time.time(),
        ))


def start_notification_worker(poll_interval=10):

    if not os.getenv("SLACK_WEBHOOK_URL"):
        print("Slack webhook is not configured.")
        return

    initialize_notification_worker()

    print("LogLens notification worker started.")
    print("Slack alerts: HIGH and CRITICAL only.")
    print("Alert cooldown: 300 seconds.")

    try:

        while True:

            alerts = load_pending_alerts()

            for event in alerts:

                if is_in_cooldown(event):

                    mark_alert_suppressed(event["id"])

                    print(
                        f"Repeated alert suppressed: "
                        f"Event {event['id']}"
                    )

                    continue

                delivered = send_slack_alert(event)

                if delivered:

                    mark_alert_sent(event)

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
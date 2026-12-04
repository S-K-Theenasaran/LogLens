import time
import pandas as pd

from loglens.storage.database import (
    initialize_database,
    load_live_logs,
)

from loglens.security.detector import (
    detect_security_events,
    detect_brute_force,
)

from loglens.security.storage import (
    initialize_security_database,
    save_security_events,
    get_notification_start_time,
    load_pending_alerts,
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


def process_slack_notifications(notify_after):

    pending = load_pending_alerts(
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
                    f"Notification delivered: "
                    f"{severity} | "
                    f"{event['component']} | "
                    f"{event['event_type']}"
                )

            else:

                print(
                    f"Notification pending: "
                    f"{event['id']}"
                )

                break

        except Exception as error:

            print(
                f"Notification error: "
                f"{type(error).__name__}"
            )

            break


def start_security_worker(poll_interval=5):

    initialize_database()
    initialize_security_database()
    initialize_heartbeat_monitor()
    initialize_ip_watchlist()

    notify_after = get_notification_start_time()

    last_processed_ip_log_id = 0

    print("LogLens security monitoring started.")
    print("Backend heartbeat monitoring enabled.")
    print("Suspicious IP tracking enabled.")
    print("IPv4 and IPv6 monitoring enabled.")
    print("Slack notifications enabled.")
    print("Notification severity: HIGH and CRITICAL only.")
    print(f"Notification start: {notify_after} UTC")

    try:

        while True:

            try:

                check_backend_heartbeats()

                logs = load_live_logs()

                if not logs.empty:

                    # Process newly received logs for IP tracking

                    new_ip_logs = logs[
                        logs["id"] > last_processed_ip_log_id
                    ]

                    if not new_ip_logs.empty:

                        new_ip_events = update_ip_watchlist(
                            new_ip_logs
                        )

                        last_processed_ip_log_id = int(
                            new_ip_logs["id"].max()
                        )

                        if new_ip_events:

                            print(
                                f"New suspicious IP events: "
                                f"{new_ip_events}"
                            )

                    # Detect security incidents

                    events = detect_security_events(
                        logs
                    )

                    threats = detect_brute_force(
                        events
                    )

                    combined = pd.concat(
                        [events, threats],
                        ignore_index=True
                    )

                    if not combined.empty:

                        inserted = save_security_events(
                            combined
                        )

                        if inserted:

                            print(
                                f"New security events "
                                f"stored: {inserted}"
                            )

                # Send serious incident notifications

                process_slack_notifications(
                    notify_after
                )

            except Exception as error:

                print(
                    f"Security monitoring error: "
                    f"{error}"
                )

            time.sleep(poll_interval)

    except KeyboardInterrupt:

        print("Security monitoring stopped.")


if __name__ == "__main__":
    start_security_worker()
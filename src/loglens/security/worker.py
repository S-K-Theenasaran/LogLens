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
)

from loglens.security.heartbeat_monitor import (
    initialize_heartbeat_monitor,
    check_backend_heartbeats,
)


def start_security_worker(poll_interval=5):

    initialize_database()
    initialize_security_database()
    initialize_heartbeat_monitor()

    print("LogLens security monitoring started.")
    print("Backend heartbeat monitoring enabled.")

    try:
        while True:

            check_backend_heartbeats()

            logs = load_live_logs()

            if not logs.empty:

                events = detect_security_events(logs)
                threats = detect_brute_force(events)

                combined = pd.concat(
                    [events, threats],
                    ignore_index=True,
                )

                if not combined.empty:

                    inserted = save_security_events(combined)

                    if inserted:
                        print(
                            f"New security events stored: {inserted}"
                        )

            time.sleep(poll_interval)

    except KeyboardInterrupt:
        print("Security monitoring stopped.")


if __name__ == "__main__":
    start_security_worker()
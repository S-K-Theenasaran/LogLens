import sqlite3

import pandas as pd

from loglens.security import storage


def test_security_event_deduplication(tmp_path, monkeypatch):

    database_path = tmp_path / "test_security.db"

    monkeypatch.setattr(
        storage,
        "DB_PATH",
        database_path
    )

    storage.initialize_security_database()

    # Verify repeated initialization is safe.

    storage.initialize_security_database()

    base_event = {
        "timestamp": pd.Timestamp("2026-12-04 09:00:00"),
        "component": "API",
        "source_ip": None,
        "event_type": "GENERAL_FAILURE",
        "severity": "MEDIUM",
        "description": "ModuleNotFoundError: No module named pandas",
        "failed_attempts": 0,
        "error_fingerprint": "fingerprint_pandas"
    }

    # Two genuine errors occurring at the same time.

    event1 = {
        **base_event,
        "log_id": 100
    }

    event2 = {
        **base_event,
        "log_id": 101
    }

    events = pd.DataFrame([
        event1,
        event2
    ])

    inserted = storage.save_security_events(events)

    assert inserted == 2

    # Reprocessing the same logs must not create duplicates.

    inserted_again = storage.save_security_events(events)

    assert inserted_again == 0

    # Aggregate threats without an individual log ID.

    aggregate_event = {
        "timestamp": pd.Timestamp("2026-12-04 09:01:00"),
        "component": "Auth",
        "source_ip": "192.0.2.10",
        "event_type": "POTENTIAL_BRUTE_FORCE",
        "severity": "HIGH",
        "description": "5 failed login attempts",
        "failed_attempts": 5,
        "log_id": None,
        "error_fingerprint": None
    }

    aggregate_events = pd.DataFrame([
        aggregate_event,
        aggregate_event
    ])

    inserted_aggregate = storage.save_security_events(
        aggregate_events
    )

    assert inserted_aggregate == 1

    # Verify stored records.

    with sqlite3.connect(database_path) as connection:

        total = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
        """).fetchone()[0]

        individual_events = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE log_id IS NOT NULL
        """).fetchone()[0]

        aggregate_count = connection.execute("""
            SELECT COUNT(*)
            FROM security_events
            WHERE log_id IS NULL
        """).fetchone()[0]

    assert total == 3
    assert individual_events == 2
    assert aggregate_count == 1
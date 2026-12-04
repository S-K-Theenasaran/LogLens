import sqlite3

from datetime import datetime, timedelta

from loglens.security import incident_grouping


def test_fingerprint_grouping(tmp_path, monkeypatch):

    database_path = tmp_path / "test_grouping.db"

    monkeypatch.setattr(
        incident_grouping,
        "DB_PATH",
        database_path
    )

    incident_grouping.initialize_incident_grouping()

    timestamp = datetime(2026, 12, 4, 9, 0, 0)

    def create_event(
        event_id,
        message,
        fingerprint,
        seconds=0,
        severity="MEDIUM"
    ):

        return {
            "id": event_id,
            "timestamp": timestamp + timedelta(
                seconds=seconds
            ),
            "component": "API",
            "event_type": "GENERAL_FAILURE",
            "severity": severity,
            "description": message,
            "error_fingerprint": fingerprint,
        }

    # First pandas error.

    event1 = create_event(
        1,
        "ModuleNotFoundError: No module named pandas",
        "fingerprint_pandas"
    )

    group1, created1 = (
        incident_grouping.group_security_event(event1)
    )

    assert created1 is True

    # Repeated pandas error.

    event2 = create_event(
        2,
        "ModuleNotFoundError: No module named pandas",
        "fingerprint_pandas",
        seconds=10
    )

    group2, created2 = (
        incident_grouping.group_security_event(event2)
    )

    assert group2 == group1
    assert created2 is False

    # Different missing module.

    event3 = create_event(
        3,
        "ModuleNotFoundError: No module named numpy",
        "fingerprint_numpy",
        seconds=20
    )

    group3, created3 = (
        incident_grouping.group_security_event(event3)
    )

    assert group3 != group1
    assert created3 is True

    # Different exception.

    event4 = create_event(
        4,
        "TypeError: Invalid argument",
        "fingerprint_typeerror",
        seconds=30
    )

    group4, created4 = (
        incident_grouping.group_security_event(event4)
    )

    assert group4 not in {group1, group3}
    assert created4 is True

    # Prevent duplicate processing.

    duplicate_group, duplicate_created = (
        incident_grouping.group_security_event(event2)
    )

    assert duplicate_group == group1
    assert duplicate_created is False

    # Same error outside the five-minute window.

    event5 = create_event(
        5,
        "ModuleNotFoundError: No module named pandas",
        "fingerprint_pandas",
        seconds=400
    )

    group5, created5 = (
        incident_grouping.group_security_event(event5)
    )

    assert group5 != group1
    assert created5 is True

    # LOW severity should not create an incident.

    event6 = create_event(
        6,
        "Minor failure",
        "fingerprint_low",
        severity="LOW"
    )

    low_group, low_created = (
        incident_grouping.group_security_event(event6)
    )

    assert low_group is None
    assert low_created is False

    # Verify persisted incident counts.

    with sqlite3.connect(database_path) as connection:

        total_groups = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incidents
        """).fetchone()[0]

        pandas_count = connection.execute("""
            SELECT event_count
            FROM grouped_incidents
            WHERE id = ?
        """, (group1,)).fetchone()[0]

        total_associations = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incident_events
        """).fetchone()[0]

    assert total_groups == 4
    assert pandas_count == 2
    assert total_associations == 5
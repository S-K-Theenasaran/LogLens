import sqlite3

from loglens.security import incident_grouping


def test_incident_grouping(tmp_path, monkeypatch):

    # Use an isolated test database.
    test_db = tmp_path / "test_grouping.db"

    monkeypatch.setattr(
        incident_grouping,
        "DB_PATH",
        test_db
    )

    incident_grouping.initialize_incident_grouping()

    first_event = {
        "id": 1,
        "component": "Database",
        "event_type": "DATABASE_UNAVAILABLE",
        "severity": "CRITICAL",
        "description": "Database connection refused",
        "timestamp": "2026-12-04 05:00:00"
    }

    second_event = {
        **first_event,
        "id": 2,
        "timestamp": "2026-12-04 05:00:10"
    }

    third_event = {
        **first_event,
        "id": 3,
        "timestamp": "2026-12-04 05:00:20"
    }

    first_id, first_new = (
        incident_grouping.group_security_event(first_event)
    )

    second_id, second_new = (
        incident_grouping.group_security_event(second_event)
    )

    third_id, third_new = (
        incident_grouping.group_security_event(third_event)
    )

    assert first_new is True
    assert second_new is False
    assert third_new is False

    assert first_id == second_id == third_id

    # Reprocess an existing event.
    incident_grouping.group_security_event(second_event)

    groups = incident_grouping.load_grouped_incidents()

    assert len(groups) == 1
    assert int(groups.iloc[0]["event_count"]) == 3

    # A failure after the five-minute window
    # should create a separate incident.

    later_event = {
        **first_event,
        "id": 4,
        "timestamp": "2026-12-04 05:06:00"
    }

    later_id, later_new = (
        incident_grouping.group_security_event(later_event)
    )

    assert later_new is True
    assert later_id != first_id

    groups = incident_grouping.load_grouped_incidents()

    assert len(groups) == 2

    # Low-risk incidents must not be grouped.

    low_event = {
        **first_event,
        "id": 5,
        "severity": "LOW"
    }

    result = incident_grouping.group_security_event(
        low_event
    )

    assert result == (None, False)

    with sqlite3.connect(test_db) as connection:

        count = connection.execute("""
            SELECT COUNT(*)
            FROM grouped_incident_events
        """).fetchone()[0]

    assert count == 4
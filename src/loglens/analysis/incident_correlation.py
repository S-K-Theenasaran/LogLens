import sqlite3

from loglens.storage.database import DB_PATH


def correlate_ml_alert(alert_id):
    """
    Find existing incidents associated with an ML anomaly.
    """

    with sqlite3.connect(DB_PATH, timeout=30) as connection:

        connection.row_factory = sqlite3.Row

        alert = connection.execute("""
            SELECT *
            FROM live_anomaly_alerts
            WHERE id = ?
        """, (alert_id,)).fetchone()

        if alert is None:
            return {
                "status": "NOT_FOUND",
                "alert_id": alert_id,
                "incidents": []
            }

        incidents = connection.execute("""
            SELECT DISTINCT i.*
            FROM grouped_incidents i

            JOIN grouped_incident_events g
                ON g.incident_id = i.id

            JOIN security_events e
                ON e.id = g.event_id

            WHERE i.component = ?

              AND julianday(e.timestamp) >= julianday(?)
              AND julianday(e.timestamp) < julianday(?)

            ORDER BY i.last_seen DESC

        """, (
            alert["component"],
            alert["window_start"],
            alert["window_end"]
        )).fetchall()

        return {
            "status": (
                "CORRELATED" if incidents
                else "UNMATCHED"
            ),
            "alert_id": alert_id,
            "component": alert["component"],
            "priority": alert["priority"],
            "summary": alert["summary"],
            "incidents": [
                dict(incident)
                for incident in incidents
            ]
        }


def investigate_ml_alert(alert_id):
    from loglens.agents.orchestrator import MultiAgentOrchestrator

    result = correlate_ml_alert(alert_id)

    result["investigations"] = []

    if result["status"] != "CORRELATED":
        return result

    orchestrator = MultiAgentOrchestrator()

    for incident in result["incidents"]:
        investigation = orchestrator.run(incident["id"])
        result["investigations"].append(investigation)

    return result


def format_investigation(investigation):

    agents = investigation.get("agent_results", {})
    detection = agents.get("detection", {})
    diagnosis = agents.get("diagnosis", {}).get("diagnosis", {})
    solution = agents.get("solution", {}).get("solution", {})

    return {
        "application": investigation.get("affected_service"),
        "severity": investigation.get("severity"),
        "problem": detection.get("description", "Unknown"),
        "explanation": diagnosis.get("explanation"),
        "possible_causes": diagnosis.get("probable_causes") or [
            "Exact cause not yet established."
        ],
        "impact": diagnosis.get("impact"),
        "recommended_actions": solution.get("recommended_fixes", []),
        "investigation_required": diagnosis.get("investigation_required", []),
        "root_cause_confirmed": diagnosis.get("root_cause_confirmed", False),
        "solution_verified": investigation.get("solution_verified", False)
    }

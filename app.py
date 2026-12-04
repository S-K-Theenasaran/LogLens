import streamlit as st
import pandas as pd
import tempfile
import sqlite3

from pathlib import Path

from loglens.dashboard.technical_reports import technical_reports_page

from loglens.security.ip_watchlist import (
    initialize_ip_watchlist,
    load_ip_watchlist,
)

from loglens.reporting.report_storage import (
    initialize_report_database,
    load_incident_report,
)

from loglens.storage.database import (
    DB_PATH,
    initialize_database,
)

from loglens.security.storage import (
    initialize_security_database,
)

from loglens.security.heartbeat_monitor import (
    initialize_heartbeat_monitor,
    load_backend_status,
)

from loglens.security.incident_grouping import (
    initialize_incident_grouping,
)


# ==========================================
# APPLICATION CONFIGURATION
# ==========================================

st.set_page_config(
    page_title="LogLens",
    page_icon="🔍",
    layout="wide",
)

initialize_database()
initialize_security_database()
initialize_heartbeat_monitor()
initialize_report_database()
initialize_ip_watchlist()
initialize_incident_grouping()

st.title("🔍 LogLens")

st.subheader(
    "Intelligent System Health and Security Monitoring"
)


# ==========================================
# DASHBOARD SETTINGS
# ==========================================

LATEST_INCIDENT_LIMIT = 10
LATEST_ERROR_LIMIT = 10


# ==========================================
# LOAD STORED AI REPORTS
# ==========================================

def get_cached_incident_report(incident):

    report = load_incident_report(incident)

    if report is not None:
        return report

    service = incident.get(
        "affected_service", "Unknown"
    )

    severity = incident.get(
        "severity", "Unknown"
    )

    return {
        "title": f"{service} Incident",

        "summary": (
            "An incident has been detected. "
            "The AI report is pending."
        ),

        "risk_level": severity.title(),

        "impact": (
            "Detailed impact assessment is pending."
        ),

        "recommendation": (
            f"Review recent logs for {service} "
            "and investigate the recorded incident."
        )
    }


# ==========================================
# LOAD LATEST GROUPED INCIDENTS
# ==========================================

def load_recent_serious_incidents():

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *

            FROM grouped_incidents

            WHERE UPPER(TRIM(severity))
                IN ('HIGH', 'CRITICAL')

            ORDER BY last_seen DESC, id DESC

            LIMIT ?

        """, connection, params=(
            LATEST_INCIDENT_LIMIT,
        ))


# ==========================================
# LOAD INCIDENT STATISTICS
# ==========================================

def load_serious_incident_counts():

    with sqlite3.connect(DB_PATH) as connection:

        rows = connection.execute("""
            SELECT
                UPPER(TRIM(severity)),
                COUNT(*)

            FROM grouped_incidents

            WHERE UPPER(TRIM(severity))
                IN ('HIGH', 'CRITICAL')

            GROUP BY UPPER(TRIM(severity))

        """).fetchall()

    return dict(rows)


# ==========================================
# LOAD GROUPED INCIDENT EVIDENCE
# ==========================================

def load_group_evidence(group_id):

    with sqlite3.connect(DB_PATH) as connection:

        evidence = pd.read_sql_query("""
            SELECT
                e.timestamp,
                e.component,
                e.event_type,
                e.severity,
                e.description,
                e.source_ip,
                e.failed_attempts

            FROM security_events e

            JOIN grouped_incident_events g
                ON e.id = g.event_id

            WHERE g.incident_id = ?

            ORDER BY e.timestamp DESC, e.id DESC

            LIMIT 10

        """, connection, params=(
            int(group_id),
        ))

        source_ips = connection.execute("""
            SELECT DISTINCT e.source_ip

            FROM security_events e

            JOIN grouped_incident_events g
                ON e.id = g.event_id

            WHERE g.incident_id = ?

              AND TRIM(e.source_ip) != ''

            ORDER BY e.source_ip

        """, (int(group_id),)).fetchall()

        delivered_events = connection.execute("""
            SELECT COUNT(*)

            FROM security_events e

            JOIN grouped_incident_events g
                ON e.id = g.event_id

            WHERE g.incident_id = ?

              AND e.slack_sent = 1

        """, (int(group_id),)).fetchone()[0]

    return evidence, source_ips, delivered_events


# ==========================================
# DISPLAY LATEST GROUPED INCIDENTS
# ==========================================

def display_latest_incident(events):

    st.subheader(
        f"Latest {LATEST_INCIDENT_LIMIT} "
        "High and Critical Incident Groups"
    )

    if events.empty:

        st.success(
            "No serious incident groups recorded."
        )

        return

    st.caption(
        f"Showing {len(events)} latest incident groups "
        "— newest to oldest."
    )

    for _, event in events.iterrows():

        severity = str(
            event["severity"]
        ).strip().upper()

        group_id = int(event["id"])

        # Stable report identity.
        # Must match the reporting worker exactly.

        incident = {

            "incident_group_id": group_id,

            "event_type": str(
                event["event_type"]
            ),

            "severity": severity,

            "affected_service": str(
                event["component"]
            ),

            "first_seen": str(
                event["first_seen"]
            )
        }

        # Read the saved report from SQLite.
        # No Groq API request is made.

        report = get_cached_incident_report(
            incident
        )

        evidence, source_ips, delivered_events = (
            load_group_evidence(group_id)
        )

        with st.container(border=True):

            incident_title = (
                incident["event_type"]
                .replace("_", " ")
                .title()
            )

            if severity == "CRITICAL":

                st.error(
                    f"Incident #{group_id} — "
                    f"{incident_title}"
                )

            else:

                st.warning(
                    f"Incident #{group_id} — "
                    f"{incident_title}"
                )

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Risk Level",
                severity.title()
            )

            col2.metric(
                "Affected Service",
                incident["affected_service"]
            )

            col3.metric(
                "Occurrences",
                int(event["event_count"])
            )

            st.caption(
                f"First detected: "
                f"{event['first_seen']} UTC"
            )

            st.caption(
                f"Last detected: "
                f"{event['last_seen']} UTC"
            )

            # Display accurate Slack delivery status.

            if int(event["slack_sent"]) == 1:

                st.success(
                    "Slack notification delivered."
                )

            elif delivered_events > 0:

                st.info(
                    "Individual event notifications "
                    "were previously delivered. "
                    "Grouped delivery is not recorded."
                )

            else:

                st.caption(
                    "Slack notification not recorded."
                )

            st.divider()

            # Stored AI report.

            st.markdown("**What happened?**")

            st.write(report["summary"])

            st.markdown("**Potential impact**")

            st.write(report["impact"])

            st.markdown("**Recommended action**")

            st.write(report["recommendation"])

            st.caption(
                "AI analysis reflects the evidence "
                "available when the report was generated."
            )

            # Local suspicious IP evidence.

            if source_ips:

                st.markdown(
                    "**Associated Source IP Addresses**"
                )

                for ip in source_ips:

                    st.code(
                        ip[0],
                        language=None
                    )

            with st.expander(
                "View latest associated security events"
            ):

                st.dataframe(
                    evidence,
                    width="stretch",
                    hide_index=True
                )

                st.caption(
                    "Showing up to 10 associated events. "
                    "All recorded events remain in SQLite."
                )

    st.caption(
        "Suspicious activity does not necessarily "
        "indicate a confirmed attack."
    )


# ==========================================
# DISPLAY ACTIVE SERVICE DISRUPTIONS
# ==========================================

def display_unreachable_services(backends):

    st.subheader(
        "Active Service Disruptions"
    )

    if backends.empty:

        st.info(
            "Waiting for service health information."
        )

        return

    offline = backends[
        backends["status"]
        .astype(str)
        .str.upper() == "UNREACHABLE"
    ].copy()

    if offline.empty:

        st.success(
            "No unreachable services detected."
        )

        return

    offline["last_heartbeat"] = pd.to_datetime(
        offline["last_heartbeat"],
        errors="coerce",
        utc=True
    )

    offline = offline.sort_values(
        "last_heartbeat",
        ascending=False,
        na_position="last"
    )

    st.warning(
        f"{len(offline)} services are "
        "currently unreachable."
    )

    st.caption(
        "All active service disruptions — "
        "newest to oldest by last response."
    )

    st.dataframe(
        offline[
            [
                "service",
                "status",
                "last_heartbeat"
            ]
        ],
        width="stretch",
        hide_index=True
    )

    # Display every unreachable service.

    for _, service in offline.iterrows():

        service_name = str(
            service["service"]
        )

        incident = {

            "event_type": "BACKEND_UNREACHABLE",

            "affected_service": service_name,

            "severity": "HIGH",

            "confirmed_cause": "Unknown",

            "last_heartbeat": str(
                service["last_heartbeat"]
            ),

            "description": (
                "The service stopped sending "
                "expected health updates."
            )
        }

        report = get_cached_incident_report(
            incident
        )

        with st.container(border=True):

            st.error(
                f"{service_name} is Unreachable"
            )

            st.markdown(
                "**Risk level:** High"
            )

            st.caption(
                f"Last response: "
                f"{service['last_heartbeat']}"
            )

            st.markdown(
                "**What happened?**"
            )

            st.write(report["summary"])

            st.markdown(
                "**Potential impact**"
            )

            st.write(report["impact"])

            st.markdown(
                "**Recommended action**"
            )

            st.write(
                report["recommendation"]
            )

            st.caption(
                "The exact cause requires verification."
            )


# ==========================================
# LIVE SYSTEM MONITORING
# ==========================================

@st.fragment(run_every="5s")
def live_monitoring():

    st.header("System Overview")

    st.caption(
        "Automatically updates every 5 seconds. "
        "All timestamps are in UTC."
    )

    backends = load_backend_status()

    events = load_recent_serious_incidents()

    st.subheader("Overall System Health")

    if backends.empty:

        st.info(
            "Waiting for connected services. "
            "System health is not yet known."
        )

    else:

        statuses = (
            backends["status"]
            .astype(str)
            .str.upper()
        )

        total = len(backends)

        online = int(
            (statuses == "ONLINE").sum()
        )

        unreachable = int(
            (statuses == "UNREACHABLE").sum()
        )

        unknown = (
            total - online - unreachable
        )

        if unreachable == total:

            st.error(
                "🔴 All registered services "
                "are unreachable."
            )

        elif unreachable > 0:

            st.warning(
                "🟠 Service Disruption Detected"
            )

        elif unknown > 0:

            st.warning(
                "🟠 System Health Partially Unknown"
            )

        else:

            st.success(
                "🟢 System Operational"
            )

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Monitored Services",
            total
        )

        col2.metric(
            "Services Online",
            online
        )

        col3.metric(
            "Unreachable Services",
            unreachable
        )

        if unknown > 0:

            st.caption(
                f"Services with unknown status: "
                f"{unknown}"
            )

        with st.expander(
            "View all service statuses"
        ):

            st.dataframe(
                backends[
                    [
                        "service",
                        "status",
                        "last_heartbeat"
                    ]
                ],
                width="stretch",
                hide_index=True
            )

    st.divider()

    display_unreachable_services(
        backends
    )

    st.divider()

    display_latest_incident(
        events
    )


# ==========================================
# SECURITY MONITORING
# ==========================================

@st.fragment(run_every="5s")
def security_monitoring():

    st.header("Security Monitoring")

    st.caption(
        "Automatically updates every 5 seconds. "
        "All timestamps are in UTC."
    )

    events = load_recent_serious_incidents()

    counts = load_serious_incident_counts()

    high = counts.get("HIGH", 0)

    critical = counts.get("CRITICAL", 0)

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Incident Groups",
        high + critical
    )

    col2.metric(
        "High Risk Groups",
        high
    )

    col3.metric(
        "Critical Risk Groups",
        critical
    )

    st.divider()

    display_latest_incident(
        events
    )

    st.caption(
        "All historical security events remain "
        "stored in SQLite. "
        f"Only the latest {LATEST_INCIDENT_LIMIT} "
        "serious incident groups are displayed."
    )


# ==========================================
# LIVE INCOMING LOGS
# ==========================================

@st.fragment(run_every="2s")
def live_incoming_logs():

    st.header("Live Incoming Logs")

    st.caption(
        "Automatically refreshes every 2 seconds. "
        "All timestamps are in UTC."
    )

    with sqlite3.connect(DB_PATH) as connection:

        total = connection.execute("""
            SELECT COUNT(*)
            FROM live_log_entries
        """).fetchone()[0]

        total_errors = connection.execute("""
            SELECT COUNT(*)

            FROM live_log_entries

            WHERE UPPER(level)
                IN ('ERROR', 'CRITICAL')

        """).fetchone()[0]

        latest_id = connection.execute("""
            SELECT MAX(id)
            FROM live_log_entries
        """).fetchone()[0]

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total Stored Logs",
        total
    )

    col2.metric(
        "Stored Errors",
        total_errors
    )

    col3.metric(
        "Latest Log ID",
        latest_id or 0
    )

    if total == 0:

        st.info(
            "Waiting for incoming logs."
        )

        return

    selected_levels = st.multiselect(
        "Filter log levels",
        [
            "INFO",
            "DEBUG",
            "WARNING",
            "WARN",
            "ERROR",
            "CRITICAL"
        ],
        default=[
            "ERROR",
            "CRITICAL"
        ]
    )

    show_heartbeats = st.checkbox(
        "Show heartbeat messages",
        value=False
    )

    if not selected_levels:

        st.info(
            "Select at least one log level."
        )

        return

    placeholders = ",".join(
        "?" for _ in selected_levels
    )

    query = f"""
        SELECT
            id,
            timestamp,
            level,
            component,
            message

        FROM live_log_entries

        WHERE UPPER(level)
            IN ({placeholders})
    """

    if not show_heartbeats:

        query += """
            AND message != 'Backend heartbeat'
        """

    query += """
        ORDER BY timestamp DESC, id DESC

        LIMIT ?
    """

    parameters = (
        selected_levels
        + [LATEST_ERROR_LIMIT]
    )

    with sqlite3.connect(DB_PATH) as connection:

        logs = pd.read_sql_query(
            query,
            connection,
            params=parameters
        )

    st.subheader(
        f"Latest {LATEST_ERROR_LIMIT} Matching Logs"
    )

    if logs.empty:

        st.info(
            "No logs match the selected filters."
        )

    else:

        st.dataframe(
            logs,
            width="stretch",
            hide_index=True
        )

    st.caption(
        "All incoming logs remain stored in SQLite. "
        f"Only the latest {LATEST_ERROR_LIMIT} "
        "matching logs are displayed."
    )


# ==========================================
# SUSPICIOUS IP WATCHLIST
# ==========================================

@st.fragment(run_every="5s")
def ip_watchlist_page():

    st.header(
        "Suspicious IP Watchlist"
    )

    st.caption(
        "Local SQLite records. "
        "Automatically updates every 5 seconds. "
        "All timestamps are in UTC."
    )

    watchlist = load_ip_watchlist()

    if watchlist.empty:

        st.info(
            "No suspicious IP addresses "
            "have been recorded."
        )

        return

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Tracked IPs",
        len(watchlist)
    )

    col2.metric(
        "IPv4",
        int(
            (watchlist["ip_version"] == 4).sum()
        )
    )

    col3.metric(
        "IPv6",
        int(
            (watchlist["ip_version"] == 6).sum()
        )
    )

    col4.metric(
        "IP-event Records",
        int(
            watchlist["event_count"].sum()
        )
    )

    st.warning(
        "These IP addresses require investigation. "
        "They are not confirmed attackers. "
        "Review the evidence before applying "
        "firewall blocks."
    )

    search = st.text_input(
        "Search IP address",
        key="watchlist_search"
    )

    risks = st.multiselect(
        "Highest recorded risk",
        [
            "CRITICAL",
            "HIGH",
            "MEDIUM",
            "LOW"
        ],
        default=[
            "CRITICAL",
            "HIGH"
        ],
        key="watchlist_risks"
    )

    version = st.selectbox(
        "IP version",
        [
            "All",
            "IPv4",
            "IPv6"
        ],
        key="watchlist_version"
    )

    filtered = watchlist[
        watchlist["highest_severity"].isin(
            risks
        )
    ].copy()

    if search.strip():

        filtered = filtered[
            filtered["ip_address"].str.contains(
                search.strip(),
                case=False,
                regex=False,
                na=False
            )
        ]

    if version != "All":

        filtered = filtered[
            filtered["ip_version"] == int(
                version[-1]
            )
        ]

    st.caption(
        f"Showing {len(filtered)} "
        f"of {len(watchlist)} tracked addresses."
    )

    if filtered.empty:

        st.info(
            "No addresses match the selected filters."
        )

        return

    st.dataframe(
        filtered,
        width="stretch",
        hide_index=True,
        column_config={
            "ip_address": "IP Address",
            "ip_version": "IP Version",
            "first_seen": "First Seen (UTC)",
            "last_seen": "Last Seen (UTC)",
            "event_count": "Recorded Events",
            "highest_severity": "Highest Risk",
            "status": "Investigation Status",
            "affected_services": "Affected Services",
            "threat_types": "Threat Types"
        }
    )

    st.divider()

    st.subheader(
        "Suspicious IP Evidence"
    )

    selected_ip = st.selectbox(
        "Select IP address to investigate",
        filtered["ip_address"].tolist(),
        key="watchlist_selected_ip"
    )

    if selected_ip:

        st.code(
            selected_ip,
            language=None
        )

        with sqlite3.connect(DB_PATH) as connection:

            evidence = pd.read_sql_query("""
                SELECT
                    e.timestamp,
                    e.component,
                    e.event_type,
                    e.severity,
                    l.message

                FROM suspicious_ip_events e

                LEFT JOIN live_log_entries l
                    ON l.id = e.log_id

                WHERE e.ip_address = ?

                ORDER BY
                    e.timestamp DESC,
                    e.log_id DESC

                LIMIT 10

            """, connection, params=(
                selected_ip,
            ))

        st.dataframe(
            evidence,
            width="stretch",
            hide_index=True
        )

        st.caption(
            "Showing the latest 10 associated "
            "log records."
        )


# ==========================================
# OFFLINE FILE ANALYSIS
# ==========================================

def file_analysis():

    st.header("File Analysis")

    st.write(
        "Upload a server log file to detect unusual "
        "activity using Isolation Forest and "
        "Local Outlier Factor."
    )

    uploaded_file = st.file_uploader(
        "Upload a server log file",
        type=["log", "txt"]
    )

    if uploaded_file is None:
        return

    if not st.button(
        "Analyze Log File",
        type="primary"
    ):
        return

    try:

        # Load ML modules only when requested.

        from loglens.pipeline import run_pipeline

        with tempfile.TemporaryDirectory() as temp_dir:

            safe_filename = Path(
                uploaded_file.name
            ).name

            file_path = (
                Path(temp_dir) / safe_filename
            )

            file_path.write_bytes(
                uploaded_file.getvalue()
            )

            with st.spinner(
                "Analyzing server logs..."
            ):

                results = run_pipeline(
                    str(file_path)
                )

        isolation_results = results[
            "isolation_results"
        ]

        lof_results = results[
            "lof_results"
        ]

        st.success(
            "Log analysis completed!"
        )

        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Analyzed Windows",
            len(results["test_features"])
        )

        col2.metric(
            "Isolation Forest Anomalies",
            int(
                isolation_results[
                    "is_anomaly"
                ].sum()
            )
        )

        col3.metric(
            "LOF Anomalies",
            int(
                lof_results[
                    "is_anomaly"
                ].sum()
            )
        )

        st.subheader(
            "Isolation Forest Results"
        )

        st.dataframe(
            isolation_results,
            width="stretch"
        )

        st.subheader(
            "Local Outlier Factor Results"
        )

        st.dataframe(
            lof_results,
            width="stretch"
        )

        st.subheader(
            "Detected Incidents"
        )

        st.write(
            "Isolation Forest Incidents"
        )

        st.dataframe(
            results["isolation_incidents"],
            width="stretch"
        )

        st.write(
            "Local Outlier Factor Incidents"
        )

        st.dataframe(
            results["lof_incidents"],
            width="stretch"
        )

        st.subheader(
            "Anomaly Explanations"
        )

        st.write(
            "Isolation Forest Explanations"
        )

        st.dataframe(
            results["isolation_explanations"],
            width="stretch"
        )

        st.write(
            "Local Outlier Factor Explanations"
        )

        st.dataframe(
            results["lof_explanations"],
            width="stretch"
        )

        st.caption(
            "Explanations show differences "
            "from training averages, "
            "not exact causes."
        )

        st.subheader(
            "Anomaly Score History"
        )

        chart1, chart2 = st.columns(2)

        with chart1:

            st.write(
                "Isolation Forest"
            )

            st.line_chart(
                isolation_results[
                    "anomaly_score"
                ]
            )

        with chart2:

            st.write(
                "Local Outlier Factor"
            )

            st.line_chart(
                lof_results[
                    "anomaly_score"
                ]
            )

        st.info(
            "Model scores have different scales."
        )

    except Exception as error:

        st.error(
            f"Analysis failed: {error}"
        )


# ==========================================
# DASHBOARD NAVIGATION
# ==========================================

st.sidebar.title(
    "LogLens Navigation"
)

mode = st.sidebar.radio(
    "Select monitoring mode",
    [
        "Live Monitoring",
        "Security Monitoring",
        "Live Incoming Logs",
        "Technical Incident Reports",
        "Suspicious IP Watchlist",
        "File Analysis"
    ]
)

st.sidebar.divider()

st.sidebar.caption(
    "LogLens Monitoring System"
)

st.sidebar.caption(
    "Persistent SQLite Storage"
)

st.sidebar.caption(
    "Automatic Incident Grouping"
)

st.sidebar.caption(
    "Independent AI Report Generation"
)


# ==========================================
# PAGE ROUTING
# ==========================================

if mode == "Live Monitoring":

    live_monitoring()

elif mode == "Security Monitoring":

    security_monitoring()

elif mode == "Live Incoming Logs":

    live_incoming_logs()

elif mode == "Technical Incident Reports":

    technical_reports_page()

elif mode == "Suspicious IP Watchlist":

    ip_watchlist_page()

else:

    file_analysis()

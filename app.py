import json
import streamlit as st
import pandas as pd
import tempfile
import sqlite3

from pathlib import Path

from loglens.dashboard.technical_reports import (
    technical_reports_page,
)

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

st.caption(
    "Intelligent System Health and Security Monitoring"
)


# ==========================================
# DASHBOARD SETTINGS
# ==========================================

LATEST_INCIDENT_LIMIT = 10
LATEST_ERROR_LIMIT = 10


# ==========================================
# LOAD DETAILED AI REPORT
# ==========================================

def load_detailed_incident_report(group_id):

    with sqlite3.connect(DB_PATH) as connection:

        row = connection.execute("""
            SELECT report_json
            FROM technical_incident_reports
            WHERE incident_id = ?
              AND ai_summary_available = 1
              AND report_status != 'REJECTED'
            ORDER BY updated_at DESC
            LIMIT 1
        """, (int(group_id),)).fetchone()

    if row is None:
        return None

    try:

        report = json.loads(row[0])

        if isinstance(report, dict):
            return report

    except (json.JSONDecodeError, TypeError):
        pass

    return None


# ==========================================
# LOAD REPORT QUEUE STATUS
# ==========================================

def load_investigation_status(group_id):

    with sqlite3.connect(DB_PATH) as connection:

        row = connection.execute("""
            SELECT status, last_error
            FROM report_jobs
            WHERE incident_id = ?
            ORDER BY updated_at DESC
            LIMIT 1
        """, (int(group_id),)).fetchone()

    if row is None:
        return "NOT_QUEUED", None

    return row[0], row[1]


# ==========================================
# DISPLAY INVESTIGATION STATUS
# ==========================================

def display_investigation_status(group_id):

    status, reason = load_investigation_status(
        group_id
    )

    status = str(status).upper()

    if status == "PENDING":

        st.info(
            "Investigation queued. LogLens is waiting "
            "to process this incident."
        )

    elif status == "PROCESSING":

        st.info(
            "LogLens is investigating this problem."
        )

    elif status == "BLOCKED":

        st.warning(
            "Automatic investigation is currently "
            "unavailable for this incident."
        )

    elif status == "COMPLETED":

        st.warning(
            "Investigation completed, but a usable "
            "detailed report is unavailable."
        )

    elif status == "SUPERSEDED":

        st.info(
            "The previous investigation was superseded "
            "by newer incident evidence."
        )

    elif status == "FAILED":

        st.warning(
            "The investigation could not be completed."
        )

    else:

        st.info(
            "An investigation has not yet been queued."
        )

    if reason:

        with st.expander("Investigation details"):

            st.text(str(reason))


# ==========================================
# DISPLAY DETAILED AI REPORT
# ==========================================


def display_detailed_incident_report(report):

    primary_error = str(
        report.get("primary_error") or ""
    )

    if "simulation: true" in primary_error.lower():

        st.info(
            "Simulated incident. These conditions and "
            "commands refer to a fictional test environment."
        )

    # ==========================================
    # PROBLEM
    # ==========================================

    st.markdown("### What happened?")

    st.write(
        report.get("error_summary")
        or report.get("summary")
        or report.get("error_explanation")
        or "A detailed explanation is unavailable."
    )

    # ==========================================
    # ROOT CAUSE
    # ==========================================

    st.markdown("### Why did it happen?")

    explanation = report.get("error_explanation")

    if explanation:

        st.write(explanation)

    causes = report.get("probable_causes", []) or []

    if causes:

        with st.expander("Possible contributing causes"):

            for cause in causes:

                if isinstance(cause, dict):

                    cause = (
                        cause.get("cause")
                        or cause.get("description")
                        or str(cause)
                    )

                st.write(f"- {cause}")

    if not report.get("root_cause_confirmed", False):

        st.caption(
            "The diagnosis is based on available evidence "
            "and has not been independently confirmed."
        )

    # ==========================================
    # BUSINESS IMPACT
    # ==========================================

    st.markdown("### Business impact")

    st.write(
        report.get("impact")
        or "The business impact has not been established."
    )

    st.divider()

    # ==========================================
    # SOLUTIONS
    # ==========================================

    st.markdown("### How to fix it")

    st.caption(
        "Proposed troubleshooting instructions. "
        "Technical review and human approval are required."
    )

    actions = report.get("recommended_actions", []) or []

    step_number = 0

    withheld = int(
        report.get("withheld_action_count", 0) or 0
    )

    for action in actions:

        if action.get("review_status") != (
            "MANUAL_REVIEW_REQUIRED"
        ):

            withheld += 1
            continue

        step_number += 1

        with st.container(border=True):

            st.markdown(
                f"**Step {step_number}: "
                f"{action.get('action', 'Troubleshooting')}**"
            )

            if action.get("explanation"):

                st.write(action["explanation"])

            if action.get("expected_result"):

                st.markdown("**Expected result**")

                st.write(action["expected_result"])

            if action.get("next_action"):

                st.markdown("**What to do next**")

                st.write(action["next_action"])

            command = action.get("command")

            precautions = action.get("precautions")

            advisories = action.get("advisories", []) or []

            if command or precautions or advisories:

                with st.expander("Technical instructions"):

                    for advisory in advisories:

                        st.warning(advisory)

                    if command:

                        st.caption(
                            "Confirm the target environment "
                            "before executing this command."
                        )

                        st.code(command, language=None)

                    if precautions:

                        st.markdown("**Precautions**")

                        st.write(precautions)

    if step_number == 0:

        st.warning(
            "No sufficiently supported resolution "
            "is currently available."
        )

    if withheld:

        st.warning(
            "Some proposed solutions require additional "
            "technical evidence before they can be used."
        )

    # ==========================================
    # RECOVERY VERIFICATION
    # ==========================================

    st.markdown("### How to confirm recovery")

    verification_steps = report.get(
        "verification_steps", []
    ) or []

    if verification_steps:

        for step in verification_steps:

            st.write(f"- {step}")

    else:

        st.caption(
            "Specific recovery verification instructions "
            "are not available."
        )

    st.caption(
        "These checks have not been executed by LogLens."
    )

    # ==========================================
    # PREVENTION
    # ==========================================

    prevention = report.get("prevention", []) or []

    if prevention:

        with st.expander("How to prevent this happening again"):

            for item in prevention:

                st.write(f"- {item}")

    # ==========================================
    # ORIGINAL ERROR EVIDENCE
    # ==========================================

    with st.expander("Original error logs"):

        logs = report.get("primary_error_logs", []) or []

        displayed = set()

        for log in logs:

            message = str(
                log.get("raw_log")
                or log.get("message")
                or ""
            ).strip()

            if not message or message in displayed:
                continue

            st.code(message, language=None)

            displayed.add(message)

        if not displayed:

            st.write(
                report.get("exact_error")
                or "No directly linked error log is available."
            )

    # ==========================================
    # ADDITIONAL INVESTIGATION DETAILS
    # ==========================================

    missing = report.get("missing_information", []) or []

    warnings = report.get("review_warnings", []) or []

    if missing or warnings:

        with st.expander("Additional investigation details"):

            for item in missing:

                st.write(f"- {item}")

            for warning in warnings:

                st.warning(warning)

    st.caption(
        "LogLens provides proposed solutions. "
        "Corrective actions are not executed automatically."
    )

    if report.get("generated_at"):

        st.caption(
            f"Investigation generated: "
            f"{report['generated_at']}"
        )

# ==========================================
# LOAD BASIC SERVICE REPORT
# ==========================================

def get_cached_incident_report(incident):

    report = load_incident_report(incident)

    if report is not None:
        return report

    service = incident.get(
        "affected_service", "Unknown"
    )

    return {
        "title": f"{service} is unreachable",

        "summary": (
            f"{service} has stopped sending "
            "expected health updates."
        ),

        "recommendation": None
    }


# ==========================================
# LOAD RECENT SERIOUS INCIDENTS
# ==========================================

def load_recent_serious_incidents():

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT *
            FROM grouped_incidents
            WHERE (
                UPPER(TRIM(severity))
                    IN ('HIGH', 'CRITICAL')

                OR (
                    UPPER(TRIM(severity)) = 'MEDIUM'
                    AND event_type = 'ML_ANOMALY'
                )
            )
            ORDER BY last_seen DESC, id DESC
            LIMIT ?
        """, connection, params=(
            LATEST_INCIDENT_LIMIT,
        ))
# ==========================================
# LOAD SECURITY INCIDENTS
# ==========================================

def load_recent_security_incidents():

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
# DISPLAY CUSTOMER-FACING INCIDENTS
# ==========================================

def display_latest_incident(events):

    st.header("Detected Problems")

    if events.empty:

        st.info(
            "No serious incidents have been recorded."
        )

        return

    for _, event in events.iterrows():

        group_id = int(event["id"])

        severity = str(
            event["severity"]
        ).strip().upper()

        service = str(event["component"])

        description = str(event["description"])

        report = load_detailed_incident_report(
            group_id
        )

        title = (
            (report or {}).get("title")
            or description
        )

        with st.container(border=True):

            # ----------------------------------
            # Incident heading
            # ----------------------------------

            st.subheader(title)

            if severity == "CRITICAL":

                st.error("Critical severity")

            elif severity == "HIGH":

                st.warning("High severity")

            else:

                st.info(
                    f"{severity.title()} severity"
                )

            st.write(
                f"**Application:** {service}"
            )

            st.caption(
                f"Last detected: "
                f"{event['last_seen']} UTC"
            )

            st.divider()

            # ----------------------------------
            # AI investigation
            # ----------------------------------

            if report is not None:

                display_detailed_incident_report(
                    report
                )

            else:

                st.markdown("### Detected error")

                st.code(
                    description,
                    language=None
                )

                st.markdown("### Investigation")

                display_investigation_status(
                    group_id
                )

            # ----------------------------------
            # Recovery information
            # ----------------------------------

            st.divider()

            st.markdown("### Recovery status")

            st.caption(
                "Incident recovery has not "
                "been confirmed."
            )

            # ----------------------------------
            # Optional technical evidence
            # ----------------------------------

            with st.expander(
                "Additional incident details"
            ):

                st.write(
                    f"Incident ID: {group_id}"
                )

                st.write(
                    f"First detected: "
                    f"{event['first_seen']} UTC"
                )

                st.write(
                    f"Recorded occurrences: "
                    f"{int(event['event_count'])}"
                )


# ==========================================
# DISPLAY UNREACHABLE SERVICES
# ==========================================


def display_unreachable_services(backends):

    if backends.empty:
        return

    offline = backends[
        backends["status"]
        .astype(str)
        .str.strip()
        .str.upper() == "UNREACHABLE"
    ].copy()

    if offline.empty:
        return

    st.header("Service Disruptions")

    for _, service in offline.iterrows():

        service_name = str(service["service"])
        last_heartbeat = str(service["last_heartbeat"])

        # Retrieve actual errors around or after
        # the last recorded heartbeat.

        with sqlite3.connect(DB_PATH) as connection:

            errors = pd.read_sql_query("""
                SELECT timestamp, component, level, message
                FROM live_log_entries
                WHERE LOWER(TRIM(component)) =
                      LOWER(TRIM(?))
                  AND UPPER(TRIM(level))
                      IN ('ERROR', 'CRITICAL')
                  AND datetime(timestamp) >=
                      datetime(?, '-15 minutes')
                  AND datetime(timestamp) <=
                      datetime('now')
                ORDER BY timestamp DESC, id DESC
                LIMIT 5
            """, connection, params=(
                service_name,
                last_heartbeat,
            ))

            related_incident = connection.execute("""
                SELECT id, description
                FROM grouped_incidents
                WHERE LOWER(TRIM(component)) =
                      LOWER(TRIM(?))
                  AND UPPER(TRIM(severity))
                      IN ('HIGH', 'CRITICAL')
                  AND datetime(last_seen) >=
                      datetime(?, '-15 minutes')
                  AND datetime(last_seen) <=
                      datetime('now')
                ORDER BY last_seen DESC, id DESC
                LIMIT 1
            """, (
                service_name,
                last_heartbeat,
            )).fetchone()

        report = None

        if related_incident is not None:

            group_id = int(related_incident[0])

            report = load_detailed_incident_report(
                group_id
            )

        with st.container(border=True):

            st.subheader(
                f"{service_name} is unreachable"
            )

            st.error(
                "Expected health updates are missing"
            )

            st.caption(
                f"Last successful heartbeat: "
                f"{last_heartbeat} UTC"
            )

            # Actual recorded errors

            st.markdown("### Recorded service errors")

            if not errors.empty:

                for _, error in errors.iterrows():

                    st.code(
                        str(error["message"]),
                        language=None
                    )

                    st.caption(
                        f"{error['level']} | "
                        f"{error['timestamp']} UTC"
                    )

                st.caption(
                    "These errors occurred near or after "
                    "the last heartbeat. Their connection "
                    "to the disruption requires verification."
                )

            else:

                st.info(
                    "No matching ERROR or CRITICAL logs "
                    "were recorded near or after the "
                    "last successful heartbeat."
                )

            st.divider()

            # Existing detailed investigation

            if report is not None:

                st.markdown("### Related investigation")

                st.caption(
                    "This investigation concerns the same "
                    "service and time period. It may not "
                    "establish the cause of the heartbeat loss."
                )

                display_detailed_incident_report(report)

            else:

                st.markdown("### What happened?")

                if related_incident is not None:

                    st.write(
                        str(related_incident[1])
                    )

                    st.markdown(
                        "### Investigation status"
                    )

                    display_investigation_status(
                        int(related_incident[0])
                    )

                else:

                    st.write(
                        f"{service_name} stopped sending "
                        "health updates."
                    )

                st.markdown("### Root cause")

                st.warning(
                    "The root cause has not been confirmed."
                )

                st.markdown("### How to investigate")

                if not errors.empty:

                    st.write(
                        f"1. Investigate the recorded "
                        f"{service_name} errors shown above."
                    )

                    st.write(
                        "2. Check whether these errors "
                        "prevented the service from responding."
                    )

                    st.write(
                        "3. Verify service dependencies "
                        "and process availability."
                    )

                else:

                    st.write(
                        f"1. Verify that the "
                        f"{service_name} process is running."
                    )

                    st.write(
                        "2. Check whether the service can "
                        "connect to the log publisher."
                    )

                    st.write(
                        "3. Verify RabbitMQ connectivity "
                        "and incoming heartbeat messages."
                    )

                    st.write(
                        "4. Check application logs for "
                        "unreported startup or shutdown errors."
                    )

            st.divider()

            st.markdown("### Recovery status")

            st.warning(
                f"Recovery of {service_name} "
                "has not been confirmed."
            )

# ==========================================
# DISPLAY SYSTEM HEALTH
# ==========================================

def display_system_health(backends):

    st.header("System Health")

    if backends.empty:

        st.info(
            "Waiting for connected services. "
            "System health is currently unknown."
        )

        return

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

    unknown = total - online - unreachable

    if unreachable == total:

        st.error(
            "All registered services are unreachable."
        )

    elif unreachable > 0:

        st.warning(
            "Service disruption detected."
        )

    elif unknown > 0:

        st.warning(
            "Some service health statuses are unknown."
        )

    else:

        st.success(
            "All registered services are responding."
        )

    for _, service in backends.iterrows():

        service_name = str(
            service["service"]
        )

        status = str(
            service["status"]
        ).upper()

        col1, col2 = st.columns([3, 1])

        col1.write(f"**{service_name}**")

        if status == "ONLINE":

            col2.success("Responding")

        elif status == "UNREACHABLE":

            col2.error("Unreachable")

        else:

            col2.warning("Unknown")

    st.caption(
        "Service availability is based on "
        "recorded heartbeat information."
    )


# ==========================================
# LIVE SYSTEM MONITORING
# ==========================================

@st.fragment(run_every="5s")
def live_monitoring():

    st.caption(
        "Automatically updates every 5 seconds. "
        "All timestamps are in UTC."
    )

    backends = load_backend_status()

    events = load_recent_serious_incidents()

    display_system_health(backends)

    st.divider()

    display_unreachable_services(backends)

    display_latest_incident(events)


# ==========================================
# SECURITY MONITORING
# ==========================================

@st.fragment(run_every="5s")
def security_monitoring():

    st.header("Security Monitoring")

    st.caption(
        "Automatically updates every 5 seconds."
    )

    events = load_recent_security_incidents()

    counts = load_serious_incident_counts()

    high = counts.get("HIGH", 0)

    critical = counts.get("CRITICAL", 0)

    st.write(
        f"**Recorded serious incidents:** "
        f"{high + critical}"
    )

    st.caption(
        "This view currently includes grouped "
        "high and critical incidents."
    )

    display_latest_incident(events)

    st.caption(
        "Suspicious activity does not necessarily "
        "indicate a confirmed attack."
    )


# ==========================================
# LIVE INCOMING LOGS
# ==========================================

@st.fragment(run_every="2s")
def live_incoming_logs():

    st.header("Live Incoming Logs")

    st.caption(
        "Automatically updates every 2 seconds. "
        "All timestamps are in UTC."
    )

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
            timestamp,
            component,
            level,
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

    if logs.empty:

        st.info(
            "No matching logs are available."
        )

        return

    st.dataframe(

        logs,

        width="stretch",

        hide_index=True,

        column_config={

            "timestamp": "Time (UTC)",

            "component": "Application",

            "level": "Severity",

            "message": "Message"
        }
    )

    st.caption(
        "Showing the latest matching logs. "
        "Historical logs remain stored in SQLite."
    )


# ==========================================
# SUSPICIOUS IP WATCHLIST
# ==========================================

@st.fragment(run_every="5s")
def ip_watchlist_page():

    st.header("Suspicious IP Watchlist")

    st.caption(
        "Automatically updates every 5 seconds."
    )

    watchlist = load_ip_watchlist()

    if watchlist.empty:

        st.info(
            "No suspicious IP addresses recorded."
        )

        return

    st.warning(
        "These addresses are associated with "
        "suspicious activity. They are not "
        "confirmed attackers."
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

        version_number = int(version[-1])

        filtered = filtered[
            filtered["ip_version"]
            == version_number
        ]

    if filtered.empty:

        st.info(
            "No matching IP addresses."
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

    selected_ip = st.selectbox(

        "Select IP address to investigate",

        filtered["ip_address"].tolist(),

        key="watchlist_selected_ip"
    )

    if selected_ip:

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


# ==========================================
# OFFLINE FILE ANALYSIS
# ==========================================

def file_analysis():

    st.header("File Analysis")

    st.write(
        "Upload a server log file to identify "
        "unusual application activity."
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
                "Investigating uploaded logs..."
            ):

                results = run_pipeline(
                    str(file_path)
                )

        st.success(
            "Log analysis completed."
        )

        st.subheader("Detected unusual activity")

        isolation_incidents = results.get(
            "isolation_incidents"
        )

        lof_incidents = results.get(
            "lof_incidents"
        )

        has_incidents = False

        if isolation_incidents is not None:

            isolation_df = pd.DataFrame(
                isolation_incidents
            )

            if not isolation_df.empty:

                has_incidents = True

                st.dataframe(

                    isolation_df,

                    width="stretch",

                    hide_index=True
                )

        if lof_incidents is not None:

            lof_df = pd.DataFrame(
                lof_incidents
            )

            if not lof_df.empty:

                has_incidents = True

                st.dataframe(

                    lof_df,

                    width="stretch",

                    hide_index=True
                )

        if not has_incidents:

            st.info(
                "No unusual activity was identified "
                "by the analysis."
            )

        st.caption(
            "Detected anomalies indicate unusual "
            "behaviour, not necessarily confirmed "
            "application failures."
        )

        # Preserve technical results separately.

        with st.expander(
            "Advanced analysis details"
        ):

            st.markdown(
                "**Isolation Forest results**"
            )

            st.dataframe(

                results["isolation_results"],

                width="stretch"
            )

            st.markdown(
                "**Local Outlier Factor results**"
            )

            st.dataframe(

                results["lof_results"],

                width="stretch"
            )

            st.markdown(
                "**Anomaly explanations**"
            )

            st.dataframe(

                results["isolation_explanations"],

                width="stretch"
            )

            st.dataframe(

                results["lof_explanations"],

                width="stretch"
            )

    except Exception as error:

        st.error(
            f"Analysis failed: {error}"
        )


# ==========================================
# DASHBOARD NAVIGATION
# ==========================================

st.sidebar.title("LogLens")

mode = st.sidebar.radio(

    "Navigation",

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
    "Intelligent Application Monitoring"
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
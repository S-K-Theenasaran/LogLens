import json
import streamlit as st
import pandas as pd
import tempfile
import sqlite3

from pathlib import Path
from contextlib import closing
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


# ==========================================
# GLOBAL DASHBOARD STYLING
# ==========================================

st.markdown("""
<style>

.block-container {
    padding-top: 2rem;
    padding-bottom: 2rem;
    max-width: 1600px;
}

[data-testid="stSidebar"] {
    border-right: 1px solid #E1DFDB;
}

[data-testid="stMetricValue"] {
    font-size: 30px;
    font-weight: 700;
}

[data-testid="stMetricLabel"] {
    font-size: 14px;
}

[data-testid="stSidebar"] label {
    font-size: 14px;
}

[data-testid="stSidebar"] [role="radiogroup"] label {
    padding: 8px;
    border-radius: 4px;
}

[data-testid="stSidebar"] [role="radiogroup"]
label:has(input:checked) {
    background-color: #FFFFFF;
    color: #A30B16;
    font-weight: 600;
}

h1 {
    font-size: 30px !important;
}

h2 {
    font-size: 21px !important;
}

h3 {
    font-size: 18px !important;
}
.block-container {
    padding-top: 1.5rem;
    padding-bottom: 1.5rem;
    padding-left: 2rem;
    padding-right: 2rem;
}

[data-testid="stVerticalBlock"] {
    gap: 0.65rem;
}

[data-testid="stSidebar"] {
    width: 250px !important;
    min-width: 250px !important;
}

[data-testid="stVerticalBlockBorderWrapper"] {
    background-color: #FFFFFF;
    border-radius: 5px;
}

hr {
    margin-top: 0.75rem !important;
    margin-bottom: 0.75rem !important;
}

[data-testid="stMetricValue"] {
    font-size: 28px;
}

[data-testid="stCaptionContainer"] {
    font-size: 13px;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# LIVE ACTIVITY DASHBOARD
# ==========================================

@st.fragment(run_every="5s")
def live_activity_page(application):

    st.title("Live Activity")

    st.caption(
        "Incoming application logs are checked by the "
        "local analyser and investigated by AI when "
        "an issue is detected."
    )

    st.divider()

    selected = (
        None
        if application == "All applications"
        else application
    )

    scope = (selected, selected)

    with closing(
        sqlite3.connect(DB_PATH, timeout=10)
    ) as conn:

        tables = {
            row[0]
            for row in conn.execute("""
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
            """)
        }

        # ======================================
        # APPLICATION TRAFFIC
        # ======================================

        traffic = pd.read_sql_query("""
            SELECT
                component AS Application,
                COUNT(*) AS logs
            FROM live_log_entries
            WHERE datetime(timestamp) >=
                  datetime('now', '-1 minute')
            GROUP BY component
        """, conn)

        latest = None

        checked = 0
        normal = 0
        classified = 0
        alerts = 0

        # ======================================
        # LOCAL ANALYSIS STATISTICS
        # ======================================

        if "live_analysis_results" in tables:

            latest = conn.execute("""
                SELECT
                    window_end,
                    interval_minutes,
                    sensitivity
                FROM live_analysis_results
                WHERE (? IS NULL OR component = ?)
                ORDER BY window_end DESC, id DESC
                LIMIT 1
            """, scope).fetchone()

            if latest:

                checked, normal, classified = (
                    conn.execute("""
                        SELECT
                            COALESCE(SUM(total_logs), 0),

                            COUNT(
                                CASE WHEN is_anomaly = 0
                                THEN 1 END
                            ),

                            COUNT(
                                CASE WHEN is_anomaly IN (0,1)
                                THEN 1 END
                            )

                        FROM live_analysis_results

                        WHERE datetime(window_end) >=
                              datetime('now', '-1 hour')

                          AND interval_minutes = ?

                          AND (
                              ? IS NULL
                              OR component = ?
                          )
                    """, (
                        latest[1],
                        *scope
                    )).fetchone()
                )

        # ======================================
        # ML ALERTS
        # ======================================

        if "live_anomaly_alerts" in tables:

            alerts = conn.execute("""
                SELECT COUNT(*)

                FROM live_anomaly_alerts

                WHERE datetime(window_end) >=
                      datetime('now', '-1 hour')

                  AND (? IS NULL OR component = ?)

            """, scope).fetchone()[0]

        # ======================================
        # AVAILABLE AI REPORTS
        # ======================================

        ready = conn.execute("""
            SELECT COUNT(DISTINCT g.id)

            FROM grouped_incidents g

            JOIN technical_incident_reports r
                ON r.incident_id = g.id

            WHERE r.ai_summary_available = 1

              AND r.report_status != 'REJECTED'

              AND datetime(g.last_seen) >=
                  datetime('now', '-1 hour')

              AND (? IS NULL OR g.component = ?)

        """, scope).fetchone()[0]

        # ======================================
        # RECENT UNUSUAL ACTIVITY
        # ======================================

        events = pd.read_sql_query("""
            SELECT
                id,
                component,
                severity,
                description,
                last_seen

            FROM grouped_incidents

            WHERE datetime(last_seen) >=
                  datetime('now', '-4 hours')

              AND (? IS NULL OR component = ?)

            ORDER BY last_seen DESC, id DESC

            LIMIT 8

        """, conn, params=scope)

    # ==========================================
    # CONNECTED APPLICATIONS
    # ==========================================

    backends = load_backend_status()

    services = traffic.rename(
        columns={"logs": "Logs / min"}
    )

    if not backends.empty:

        status = backends[
            ["service", "status"]
        ].rename(
            columns={
                "service": "Application",
                "status": "Status"
            }
        )

        services = status.merge(
            services,
            on="Application",
            how="outer"
        )

    else:

        services["Status"] = "UNKNOWN"

    services["Logs / min"] = (
        services["Logs / min"]
        .fillna(0)
        .astype(int)
    )

    services["Status"] = (
        services["Status"]
        .fillna("UNKNOWN")
        .astype(str)
        .str.upper()
        .replace({
            "ONLINE": "Responding",
            "UNREACHABLE": "Unreachable",
            "UNKNOWN": "Unknown"
        })
    )

    if selected is not None:

        services = services[
            services["Application"] == selected
        ]

    # ==========================================
    # LOCAL ANALYSER AND AI SUMMARY LAYERS
    # ==========================================

    left, right = st.columns([2, 1])

    with left:

        with st.container(border=True):

            st.subheader("Local log analyser layer")

            st.caption(
                "Detects unusual application activity "
                "using locally trained machine learning "
                "models."
            )

            if latest:

                lag = (
                    pd.Timestamp.now(tz="UTC")
                    - pd.to_datetime(
                        latest[0],
                        utc=True
                    )
                ).total_seconds()

                if -60 <= lag <= (
                    latest[1] + 2
                ) * 60:

                    st.success(
                        "Recent analysis available"
                    )

                else:

                    st.warning(
                        "Analysis may be delayed"
                    )

                st.caption(
                    f"Last completed window: {latest[0]}"
                )

                st.write(
                    f"**Sensitivity:** {latest[2]}"
                    f" | **Window:** {latest[1]} minutes"
                )

            else:

                st.info(
                    "No completed analysis windows "
                    "available."
                )

            st.divider()

            info1, info2 = st.columns(2)

            with info1:

                st.caption("Connected applications")

                st.write(
                    f"**{len(services)} applications listed**"
                )

            with info2:

                st.caption("Local checks")

                st.write(
                    "**Errors and unusual behaviour**"
                )

    with right:

        with st.container(border=True):

            st.subheader("AI summary layer")

            st.caption(
                "Investigations explain what happened, "
                "possible causes and recommended solutions."
            )

            st.metric(
                "Reports ready (1h)",
                ready
            )

            st.caption(
                "Based on saved AI reports. "
                "Human review required."
            )

    # ==========================================
    # DASHBOARD METRIC CARDS
    # ==========================================

    col1, col2, col3, col4 = st.columns(4)

    with col1:

        with st.container(border=True):

            st.metric(
                "Logs checked (1h)",
                f"{checked:,}" if latest else "N/A"
            )

            st.caption(
                "Processed by local analyser"
            )

    with col2:

        with st.container(border=True):

            normal_percentage = (
                f"{100 * normal / classified:.1f}%"
                if classified
                else "N/A"
            )

            st.metric(
                "Normal windows (1h)",
                normal_percentage
            )

            st.caption(
                "Classified monitoring windows"
            )

    with col3:

        with st.container(border=True):

            st.metric(
                "ML alerts (1h)",
                alerts
                if "live_anomaly_alerts" in tables
                else "N/A"
            )

            st.caption(
                "Unusual behaviour detected"
            )

    with col4:

        with st.container(border=True):

            responding = int(
                (
                    services["Status"] == "Responding"
                ).sum()
            )

            st.metric(
                "Responding apps",
                responding
            )

            st.caption(
                "Based on heartbeat information"
            )

    # ==========================================
    # CONNECTED APPLICATIONS TABLE
    # ==========================================

    left, right = st.columns(2)

    with left:

        with st.container(border=True):

            st.subheader("Connected apps")

            if services.empty:

                st.info(
                    "No recent or registered applications."
                )

            else:

                display = services[
                    [
                        "Application",
                        "Status",
                        "Logs / min"
                    ]
                ]

                colors = {
                    "Responding": "#147D43",
                    "Unreachable": "#A30B16",
                    "Unknown": "#87631A"
                }

                styled = display.style.apply(
                    lambda column: [
                        (
                            f"color: "
                            f"{colors.get(value, '#555555')};"
                            "font-weight: 600"
                        )
                        for value in column
                    ],
                    subset=["Status"]
                )

                st.dataframe(
                    styled,
                    hide_index=True,
                    width="stretch"
                )

            st.caption(
                "Availability reflects recorded "
                "heartbeat status."
            )

    # ==========================================
    # RECENT UNUSUAL ACTIVITY TABLE
    # ==========================================

    with right:

        with st.container(border=True):

            st.subheader("Recent unusual activity")

            if events.empty:

                st.info(
                    "No grouped incidents recorded "
                    "during the last four hours."
                )

            else:

                rows = []

                for _, event in events.iterrows():

                    report = (
                        load_detailed_incident_report(
                            event["id"]
                        )
                        or {}
                    )

                    rows.append({

                        "Application":
                            event["component"],

                        "Priority":
                            event["severity"],

                        "What was noticed":
                            report.get("title")
                            or event["description"]
                    })

                st.dataframe(
                    pd.DataFrame(rows),
                    hide_index=True,
                    width="stretch"
                )

            st.caption(
                "Open Incidents for explanations "
                "and recommended solutions."
            )

    st.caption(
        "Automatically refreshed every 5 seconds. "
        "All timestamps are in UTC."
    )

# ==========================================
# ALERTS DASHBOARD
# ==========================================

@st.fragment(run_every="5s")
def alerts_page(application):

    st.title("Alerts")

    st.caption(
        "Unusual activity spotted by the local analyser, "
        "with AI explanations and recommended solutions."
    )

    st.divider()

    selected = (
        None
        if application == "All applications"
        else application
    )

    scope = (selected, selected)

    with closing(
        sqlite3.connect(DB_PATH, timeout=10)
    ) as conn:

        tables = {
            row[0]
            for row in conn.execute("""
                SELECT name FROM sqlite_master
                WHERE type = 'table'
            """)
        }

        if "live_anomaly_alerts" not in tables:
            st.info("No ML alert data available.")
            return

        alerts = pd.read_sql_query("""
            SELECT
                a.id,
                a.component,
                a.window_start,
                a.window_end,
                a.priority,
                a.total_logs,
                a.summary,
                g.id AS incident_id

            FROM live_anomaly_alerts a

            LEFT JOIN grouped_incidents g
                ON g.error_fingerprint =
                    'ml-alert:' || a.id
                AND g.event_type = 'ML_ANOMALY'

            WHERE datetime(a.window_end) >=
                  datetime('now', '-4 hours')

              AND (? IS NULL OR a.component = ?)

            ORDER BY a.window_end DESC, a.id DESC

        """, conn, params=scope)

        sensitivity = None
        activity = pd.DataFrame()

        if "live_analysis_results" in tables:

            latest = conn.execute("""
                SELECT interval_minutes, sensitivity
                FROM live_analysis_results
                WHERE (? IS NULL OR component = ?)
                ORDER BY window_end DESC, id DESC
                LIMIT 1
            """, scope).fetchone()

            if latest:

                interval, sensitivity = latest

                activity = pd.read_sql_query("""
                    SELECT
                        window_start AS Time,

                        ROUND(
                            100.0 *
                            SUM(
                                CASE WHEN is_anomaly = 1
                                THEN 1 ELSE 0 END
                            ) / COUNT(*),
                            2
                        ) AS "Unusual windows (%)"

                    FROM live_analysis_results

                    WHERE datetime(window_end) >=
                          datetime('now', '-4 hours')

                      AND is_anomaly IN (0, 1)

                      AND interval_minutes = ?

                      AND sensitivity = ?

                      AND (
                          ? IS NULL OR component = ?
                      )

                    GROUP BY window_start
                    ORDER BY window_start

                """, conn, params=(
                    interval,
                    sensitivity,
                    *scope
                ))

    # ==========================================
    # LOAD AVAILABLE INVESTIGATIONS
    # ==========================================

    reports = {}

    for _, alert in alerts.iterrows():

        if pd.notna(alert["incident_id"]):

            incident_id = int(alert["incident_id"])

            report = load_detailed_incident_report(
                incident_id
            )

            if report:
                reports[int(alert["id"])] = report

    # ==========================================
    # SUMMARY CARDS
    # ==========================================

    most_affected = (
        alerts["component"].value_counts().index[0]
        if not alerts.empty
        else "None"
    )

    sensitivity_names = {
        "LOW": "Low",
        "MEDIUM": "Balanced",
        "HIGH": "High"
    }

    sensitivity_label = sensitivity_names.get(
        str(sensitivity).upper(),
        "Unknown"
    )

    metrics = [
        (
            "Unusual periods",
            alerts["window_start"].nunique(),
            "Detected in the last 4 hours"
        ),
        (
            "Most affected app",
            most_affected,
            "Based on recorded ML alerts"
        ),
        (
            "Sensitivity",
            sensitivity_label,
            "Recorded analyser setting"
        ),
        (
            "AI summaries ready",
            len(reports),
            "Available for human review"
        )
    ]

    columns = st.columns(4)

    for column, metric in zip(columns, metrics):

        with column:

            with st.container(border=True):

                st.caption(metric[0])

                st.subheader(str(metric[1]))

                st.caption(metric[2])

    # ==========================================
    # AI INCIDENT SUMMARY
    # ==========================================

    with st.container(border=True):

        st.subheader("AI Incident Summary")

        if reports:

            latest_report_id = next(iter(reports))

            report = reports[latest_report_id]

            st.markdown(
                f"**{report.get('title', 'Investigation')}**"
            )

            left, right = st.columns(2)

            with left:

                st.markdown("**What happened**")

                st.write(
                    report.get("error_summary")
                    or report.get("error_explanation")
                    or "Summary unavailable."
                )

            with right:

                st.markdown(
                    "**What you can do to fix it**"
                )

                actions = [
                    action
                    for action in report.get(
                        "recommended_actions", []
                    )
                    if action.get("review_status")
                    == "MANUAL_REVIEW_REQUIRED"
                ]

                for action in actions[:3]:

                    st.write(
                        "- " + action.get(
                            "action",
                            "Investigate the problem"
                        )
                    )

            if not report.get("root_cause_confirmed"):

                st.caption(
                    "Root cause has not been confirmed."
                )

            st.caption(
                "Recommendations require human review."
            )

        else:

            st.info(
                "No completed AI summaries are available "
                "for recent ML alerts."
            )

    # ==========================================
    # ERROR ACTIVITY CHART
    # ==========================================

    with st.container(border=True):

        st.subheader("Unusual activity over time")

        st.caption(
            "Percentage of classified application "
            "windows flagged as anomalous."
        )

        if activity.empty:

            st.info("No recent analysis data available.")

        else:

            activity["Time"] = pd.to_datetime(
                activity["Time"],
                utc=True
            )

            st.line_chart(
                activity,
                x="Time",
                y="Unusual windows (%)",
                color="#16749B",
                height=260
            )

    # ==========================================
    # FLAGGED TIME PERIODS
    # ==========================================

    with st.container(border=True):

        st.subheader("Flagged time periods")

        search = st.text_input(
            "Search by app or issue",
            placeholder="Search alerts...",
            key="alerts_search"
        )

        filtered = alerts.copy()

        if search.strip():

            matches = (
                filtered["component"].str.contains(
                    search,
                    case=False,
                    regex=False,
                    na=False
                )
                |
                filtered["summary"].str.contains(
                    search,
                    case=False,
                    regex=False,
                    na=False
                )
            )

            filtered = filtered[matches]

        if filtered.empty:

            st.info("No matching alerts recorded.")

        else:

            display = filtered[
                [
                    "window_start",
                    "window_end",
                    "component",
                    "priority",
                    "total_logs",
                    "summary"
                ]
            ].rename(columns={
                "window_start": "From (UTC)",
                "window_end": "To (UTC)",
                "component": "Application",
                "priority": "Severity",
                "total_logs": "Logs checked",
                "summary": "What was noticed"
            })

            severity_colors = {
                "CRITICAL": "#A30B16",
                "HIGH": "#A30B16",
                "MEDIUM": "#9A6700",
                "LOW": "#147D43"
            }

            styled = display.style.apply(
                lambda column: [
                    "font-weight:600;color:"
                    + severity_colors.get(
                        str(value).upper(),
                        "#555555"
                    )
                    for value in column
                ],
                subset=["Severity"]
            )

            st.dataframe(
                styled,
                hide_index=True,
                width="stretch"
            )

            st.download_button(
                "Download alerts",
                data=display.to_csv(index=False),
                file_name="loglens_alerts.csv",
                mime="text/csv"
            )

            # ==================================
            # SELECT AN ALERT FOR INVESTIGATION
            # ==================================

            labels = {
                int(row["id"]): (
                    f"{row['component']} | "
                    f"{row['priority']} | "
                    f"{row['window_start']}"
                )
                for _, row in filtered.iterrows()
            }

            alert_id = st.selectbox(
                "View alert investigation",
                options=list(labels.keys()),
                format_func=lambda value: labels[value],
                key="selected_ml_alert"
            )

            selected_alert = filtered[
                filtered["id"] == alert_id
            ].iloc[0]

            if alert_id in reports:

                with st.expander(
                    "Full AI investigation"
                ):

                    display_detailed_incident_report(
                        reports[alert_id]
                    )

            elif pd.notna(
                selected_alert["incident_id"]
            ):

                display_investigation_status(
                    int(selected_alert["incident_id"])
                )

            else:

                st.info(
                    "No separate incident investigation "
                    "is associated with this ML alert."
                )

    st.caption(
        "Automatically refreshed every 5 seconds. "
        "All timestamps are in UTC."
    )

# ==========================================
# INCIDENTS DASHBOARD
# ==========================================

@st.fragment(run_every="5s")
def incidents_page(application):

    selected = (
        None
        if application == "All applications"
        else application
    )

    with closing(
        sqlite3.connect(DB_PATH, timeout=10)
    ) as conn:

        incidents = pd.read_sql_query("""
            SELECT *
            FROM grouped_incidents

            WHERE UPPER(TRIM(severity))
                  IN ('MEDIUM', 'HIGH', 'CRITICAL')

              AND (? IS NULL OR component = ?)

            ORDER BY last_seen DESC, id DESC

            LIMIT 20

        """, conn, params=(selected, selected))

    header, counter = st.columns([4, 1])

    with header:

        st.title("Incidents")

        st.caption(
            "Related errors grouped by the local analyser, "
            "with plain-English AI investigations."
        )

    with counter:

        st.caption("Recent incidents shown")
        st.subheader(str(len(incidents)))

        st.divider()

    # ==========================================
    # FILTER INCIDENTS
    # ==========================================

    left, right = st.columns([3, 1])

    with left:

        search = st.text_input(
            "Search incidents",
            placeholder="Search by application or problem...",
            key="incident_search"
        )

    with right:

        priority = st.selectbox(
            "Priority",
            ["All priorities", "CRITICAL", "HIGH", "MEDIUM"],
            key="incident_priority"
        )

    if priority != "All priorities":

        incidents = incidents[
            incidents["severity"]
            .astype(str)
            .str.upper() == priority
        ]

    if incidents.empty:

        st.info("No matching incidents recorded.")

    # ==========================================
    # INCIDENT CARDS
    # ==========================================

    displayed = 0

    for _, incident in incidents.iterrows():

        incident_id = int(incident["id"])

        service = str(incident["component"])

        severity = str(
            incident["severity"]
        ).upper()

        report = load_detailed_incident_report(
            incident_id
        )

        title = (
            (report or {}).get("title")
            or incident["description"]
        )

        if search.strip():

            searchable = (
                f"{title} {service} "
                f"{incident['description']}"
            ).lower()

            if search.strip().lower() not in searchable:
                continue

        displayed += 1

        with st.container(border=True):

            # ==================================
            # INCIDENT HEADING
            # ==================================

            title_col, priority_col = st.columns([4, 1])

            with title_col:

                st.caption(f"INC-{incident_id}")

                st.subheader(title)

            with priority_col:

                if severity == "CRITICAL":

                    st.error("Critical priority")

                elif severity == "HIGH":

                    st.error("High priority")

                else:

                    st.warning("Medium priority")

            first_seen = pd.to_datetime(
                incident["first_seen"],
                utc=True,
                errors="coerce"
            )

            last_seen = pd.to_datetime(
                incident["last_seen"],
                utc=True,
                errors="coerce"
            )

            if pd.notna(first_seen) and pd.notna(last_seen):

                st.caption(
                    f"{first_seen.strftime('%d %b %Y, %H:%M:%S')}"
                    f" – "
                    f"{last_seen.strftime('%d %b %Y, %H:%M:%S')}"
                    f" UTC"
                )

            st.divider()

            # ==================================
            # AFFECTED APPLICATIONS AND TIMELINE
            # ==================================

            affected_col, timeline_col = st.columns(
                [1, 2]
            )

            with affected_col:

                st.markdown("**Affected applications**")

                affected = (
                    (report or {}).get(
                        "affected_applications"
                    )
                    or [service]
                )

                for app in dict.fromkeys(
                    str(item) for item in affected
                ):

                    st.write(f"- {app}")

                st.caption(
                    "Affected applications identified "
                    "by recorded incident evidence."
                )

                st.metric(
                    "Recorded occurrences",
                    int(incident["event_count"])
                )

                related = (report or {}).get(
                    "possibly_related_applications",
                    []
                ) or []

                if related:

                    with st.expander(
                        "Possibly related applications"
                    ):

                        for app in related:
                            st.write(f"- {app}")

                        st.caption(
                            "A causal relationship "
                            "has not been confirmed."
                        )

            with timeline_col:

                st.markdown("**What happened first**")

                timeline = (
                    (report or {}).get("timeline", [])
                    or []
                )

                if timeline:

                    rows = []

                    for item in timeline:

                        rows.append({
                            "Time (UTC)":
                                item.get("timestamp", ""),

                            "Application":
                                item.get("service", service),

                            "Recorded activity":
                                item.get("description")
                                or item.get("message")
                                or ""
                        })

                    timeline_df = pd.DataFrame(rows)

                    timeline_df["Time (UTC)"] = (
                        pd.to_datetime(
                            timeline_df["Time (UTC)"],
                            utc=True,
                            errors="coerce"
                        )
                    )

                    timeline_df = (
                        timeline_df
                        .sort_values("Time (UTC)")
                        .drop_duplicates()
                        .head(3)
                    )

                    st.dataframe(
                        timeline_df,
                        hide_index=True,
                        width="stretch",
                        column_config={
                            "Recorded activity":
                                st.column_config.TextColumn(
                                    width="large"
                                )
                        }
                    )

                else:

                    evidence, _, _ = load_group_evidence(
                        incident_id
                    )

                    if not evidence.empty:

                        timeline_df = evidence[
                            [
                                "timestamp",
                                "component",
                                "description"
                            ]
                        ].copy()

                        timeline_df = (
                            timeline_df
                            .sort_values("timestamp")
                            .rename(columns={
                                "timestamp": "Time (UTC)",
                                "component": "Application",
                                "description":
                                    "Recorded activity"
                            })
                        )

                        st.dataframe(
                            timeline_df,
                            hide_index=True,
                            width="stretch"
                        )

                    else:

                        st.info(
                            "Incident timeline unavailable."
                        )

            st.divider()

            # ==================================
            # AI SUMMARY AND SOLUTIONS
            # ==================================

            if report:

                summary_col, solution_col = st.columns(2)

                with summary_col:

                    st.markdown(
                        "**AI summary: What happened**"
                    )

                    st.write(
                        report.get("error_summary")
                        or report.get("error_explanation")
                        or "Summary unavailable."
                    )

                    if report.get("impact"):

                        st.markdown("**Business impact**")

                        st.write(report["impact"])

                with solution_col:

                    st.markdown(
                        "**What you can do to fix it**"
                    )

                    actions = [
                        action
                        for action in report.get(
                            "recommended_actions", []
                        )
                        if action.get("review_status")
                        == "MANUAL_REVIEW_REQUIRED"
                    ]

                    if actions:

                        for number, action in enumerate(
                            actions[:3], 1
                        ):

                            st.markdown(
                                f"**{number}. "
                                f"{action.get('action', 'Investigate')}**"
                            )

                            if action.get("explanation"):

                                st.caption(
                                    action["explanation"]
                                )

                    else:

                        st.info(
                            "No reviewed troubleshooting "
                            "instructions are available."
                        )

                if "simulation: true" in str(
                    report.get("primary_error") or ""
                ).lower():

                    st.info(
                        "Simulated incident. Commands "
                        "refer to a fictional environment."
                    )

                if not report.get(
                    "root_cause_confirmed", False
                ):

                    st.caption(
                        "Root cause has not been confirmed."
                    )

                with st.expander(
                    "View full investigation and technical instructions"
                ):

                    display_detailed_incident_report(
                        report
                    )

            else:

                st.markdown("**Detected problem**")

                st.write(incident["description"])

                display_investigation_status(
                    incident_id
                )

            st.caption(
                "Recovery has not been confirmed. "
                "Recommendations require human review."
            )

    if displayed == 0 and not incidents.empty:

        st.info("No incidents match your search.")

    # ==========================================
    # SERVICE DISRUPTIONS
    # ==========================================

    backends = load_backend_status()

    if selected is not None and not backends.empty:

        backends = backends[
            backends["service"] == selected
        ]

    display_unreachable_services(backends)

    st.caption(
        "Automatically refreshed every 5 seconds. "
        "All timestamps are in UTC."
    )

# ==========================================
# ERROR PATTERNS DASHBOARD
# ==========================================

@st.fragment(run_every="5s")
def error_patterns_page(application):

    st.title("Error Patterns")

    st.caption(
        "Repeated log messages grouped by "
        "the local analyser."
    )

    st.divider()

    selected = (
        None
        if application == "All applications"
        else application
    )

    with closing(
        sqlite3.connect(DB_PATH, timeout=10)
    ) as conn:

        exists = conn.execute("""
            SELECT 1
            FROM sqlite_master
            WHERE type = 'table'
              AND name = 'live_log_patterns'
        """).fetchone()

        if not exists:
            st.info("No recognized patterns available.")
            return

        patterns = pd.read_sql_query("""
            SELECT
                id,
                component,
                template,
                occurrence_count,
                error_count,
                warning_count,
                first_seen,
                last_seen,
                status

            FROM live_log_patterns

            WHERE (? IS NULL OR component = ?)

            ORDER BY occurrence_count DESC

        """, conn, params=(selected, selected))

    if patterns.empty:

        st.info(
            "Waiting for the local analyser "
            "to recognize log patterns."
        )

        return

    # ======================================
    # PATTERN SUMMARY CARDS
    # ======================================

    normal_patterns = patterns[
        (patterns["error_count"] == 0)
        & (patterns["warning_count"] == 0)
    ]

    error_patterns = patterns[
        patterns["error_count"] > 0
    ].sort_values(
        "last_seen",
        ascending=False
    )

    left, right = st.columns(2)

    with left:

        with st.container(border=True):

            st.caption(
                "Most common routine message"
            )

            if not normal_patterns.empty:

                normal = normal_patterns.iloc[0]

                st.subheader(
                    f"{int(normal['occurrence_count']):,} times"
                )

                st.success(
                    str(normal["template"])
                )

                st.caption(
                    f"Application: {normal['component']}"
                    " · No recorded errors or warnings"
                )

            else:

                st.info("No routine patterns recorded.")

    with right:

        with st.container(border=True):

            st.caption(
                "Recently observed error pattern"
            )

            if not error_patterns.empty:

                error = error_patterns.iloc[0]

                st.subheader(
                    f"{int(error['error_count']):,} errors"
                )

                message = str(error["template"])

                st.error(
                message.split(". ")[0]
)

                with st.expander("Full error message"):
                 st.write(message)
                st.caption(
                    f"Application: {error['component']}"
                )

            else:

                st.success(
                    "No error-bearing patterns recorded."
                )

    # ======================================
    # PATTERN TABLE
    # ======================================

    with st.container(border=True):

        st.subheader("Recognized log patterns")

        left, middle, right = st.columns([2, 1, 1])

        with left:

            search = st.text_input(
                "Search patterns",
                placeholder="Search by app or message...",
                key="pattern_search"
            )

        with middle:

            statuses = sorted(
                patterns["status"]
                .dropna()
                .unique()
                .tolist()
            )

            status = st.selectbox(
                "Status",
                ["All statuses", *statuses],
                key="pattern_status"
            )

        with right:

            sort_order = st.selectbox(
                "Sort by",
                [
                    "Most frequent",
                    "Most recent",
                    "Most errors"
                ],
                key="pattern_sort"
            )

        filtered = patterns.copy()

        if search.strip():

            filtered = filtered[
                filtered["template"].str.contains(
                    search.strip(),
                    case=False,
                    regex=False,
                    na=False
                )
                |
                filtered["component"].str.contains(
                    search.strip(),
                    case=False,
                    regex=False,
                    na=False
                )
            ]

        if status != "All statuses":

            filtered = filtered[
                filtered["status"] == status
            ]

        sort_columns = {
            "Most frequent": "occurrence_count",
            "Most recent": "last_seen",
            "Most errors": "error_count"
        }

        filtered = filtered.sort_values(
            sort_columns[sort_order],
            ascending=False
        )

        display = filtered.copy()

        display["id"] = display["id"].apply(
            lambda value: f"P-{int(value):03d}"
        )

        display = display.rename(columns={
            "id": "Pattern ID",
            "component": "Application",
            "template": "Pattern description",
            "occurrence_count": "Times seen",
            "error_count": "Errors",
            "warning_count": "Warnings",
            "status": "Status",
            "first_seen": "First seen (UTC)",
            "last_seen": "Last seen (UTC)"
        })

        display = display[
            [
                "Pattern ID",
                "Application",
                "Pattern description",
                "Times seen",
                "Status",
                "Errors",
                "Warnings",
                "First seen (UTC)",
                "Last seen (UTC)"
            ]
        ]

        st.caption(
            f"{min(len(display), 100)} shown "
            f"of {len(filtered):,} matching patterns"
            f" · {len(patterns):,} total recognized"
        )

        if display.empty:

            st.info("No matching patterns.")

        else:

            colors = {
                "NORMAL": "#147D43",
                "KNOWN": "#147D43",
                "WATCH": "#9A6700",
                "NEW": "#9A6700",
                "UNUSUAL": "#A30B16",
                "ERROR": "#A30B16"
            }

            styled = display.head(100).style.apply(
                lambda column: [
                    "font-weight:600;color:"
                    + colors.get(
                        str(value).upper(),
                        "#555555"
                    )
                    for value in column
                ],
                subset=["Status"]
            )

            st.dataframe(
                styled,
                hide_index=True,
                width="stretch",
                height=420,
                column_config={
                    "Pattern description":
                        st.column_config.TextColumn(
                            width="large"
                        )
                }
            )

            st.download_button(
                "Export patterns",
                data=display.to_csv(index=False),
                file_name="loglens_patterns.csv",
                mime="text/csv"
            )

    st.caption(
        "Pattern counts are based on locally processed "
        "logs. Automatically refreshed every 5 seconds."
    )

# ==========================================
# SAMPLE ERRORS DASHBOARD
# ==========================================

def sample_errors_page(application):

    st.title("Sample Errors")

    st.caption(
        "Upload or paste example errors "
        "to recognize recurring problems."
    )

    st.divider()

    # Initialize sample error storage

    with closing(
        sqlite3.connect(DB_PATH, timeout=10)
    ) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS
            dashboard_sample_errors (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                name TEXT NOT NULL,

                component TEXT NOT NULL,

                sample_log TEXT NOT NULL,

                helpful_note TEXT,

                created_at TEXT DEFAULT CURRENT_TIMESTAMP,

                UNIQUE(component, sample_log)
            )
        """)

        conn.commit()

        apps = [
            row[0]
            for row in conn.execute("""
                SELECT DISTINCT component
                FROM live_log_entries
                WHERE component IS NOT NULL
                  AND TRIM(component) != ''
                ORDER BY component
            """)
        ]

    left, right = st.columns(2)

    uploaded_sample = ""

    # ======================================
    # UPLOAD SAMPLE ERROR
    # ======================================

    with left:

        with st.container(border=True):

            st.subheader("Upload a sample log file")

            st.caption(
                "Upload a file containing an example "
                "error you want LogLens to recognize."
            )

            uploaded = st.file_uploader(
                "Sample log file",
                type=["log", "txt", "json"],
                key="sample_error_upload"
            )

            if uploaded is not None:

                if uploaded.size > 1024 * 1024:

                    st.warning(
                        "Please upload a sample "
                        "smaller than 1 MB."
                    )

                else:

                    content = uploaded.getvalue().decode(
                        "utf-8",
                        errors="replace"
                    )

                    lines = [
                        line.strip()
                        for line in content.splitlines()
                        if line.strip()
                    ]

                    if lines:

                        uploaded_sample = st.selectbox(
                            "Select the example log line",
                            lines,
                            key="uploaded_sample_line"
                        )

                        st.code(
                            uploaded_sample,
                            language=None
                        )

    # ======================================
    # MANUAL ERROR REGISTRATION
    # ======================================

    with right:

        with st.container(border=True):

            st.subheader("Add an error example")

            with st.form("sample_error_form"):

                name = st.text_input(
                    "Short name",
                    placeholder="Payment gateway timeout"
                )

                component = st.selectbox(
                    "Application",
                    apps if apps else ["Unknown"]
                )

                manual_sample = st.text_area(
                    "Sample error log line",
                    placeholder=(
                        "Paste a recurring error message..."
                    )
                )

                note = st.text_area(
                    "Helpful note (optional)",
                    placeholder=(
                        "Usually means the payment "
                        "partner is slow."
                    )
                )

                st.caption(
                    "Remove passwords, API keys and "
                    "personal information before saving."
                )

                submitted = st.form_submit_button(
                    "Save error example",
                    type="primary"
                )

            if submitted:

                sample = (
                    manual_sample.strip()
                    or uploaded_sample.strip()
                )

                if not name.strip() or not sample:

                    st.warning(
                        "Enter a short name and "
                        "an example error."
                    )

                elif not apps:

                    st.warning(
                        "No applications have been "
                        "registered yet."
                    )

                else:

                    with closing(
                        sqlite3.connect(
                            DB_PATH,
                            timeout=10
                        )
                    ) as conn:

                        cursor = conn.execute("""
                            INSERT INTO dashboard_sample_errors (
                                name,
                                component,
                                sample_log,
                                helpful_note
                            )
                            VALUES (?, ?, ?, ?)

                            ON CONFLICT(
                                component,
                                sample_log
                            )
                            DO UPDATE SET

                                name = excluded.name,

                                helpful_note =
                                    excluded.helpful_note

                        """, (
                            name.strip(),
                            component,
                            sample,
                            note.strip()
                        ))

                        conn.commit()

                    st.success(
                        "Error example saved successfully."
                    )

    # ======================================
    # SAVED ERROR EXAMPLES
    # ======================================

    selected = (
        None
        if application == "All applications"
        else application
    )

    with closing(
        sqlite3.connect(DB_PATH, timeout=10)
    ) as conn:

        examples = pd.read_sql_query("""
            SELECT

                s.id,

                s.name,

                s.component,

                s.sample_log,

                s.helpful_note,

                (
                    SELECT COUNT(*)

                    FROM live_log_entries l

                    WHERE l.component = s.component

                      AND datetime(l.timestamp) >=
                          datetime('now', 'start of day')

                      AND instr(
                          LOWER(l.message),
                          LOWER(s.sample_log)
                      ) > 0

                ) AS matches_today

            FROM dashboard_sample_errors s

            WHERE (? IS NULL OR s.component = ?)

            ORDER BY s.id DESC

        """, conn, params=(selected, selected))

    with st.container(border=True):

        st.subheader("Saved error examples")

        st.caption(
            f"{len(examples)} examples saved "
            "for the selected applications"
        )

        if examples.empty:

            st.info("No error examples saved yet.")

        else:

            display = examples.drop(
                columns=["id"]
            ).rename(columns={

                "name": "Example name",

                "component": "Application",

                "sample_log": "Sample log",

                "helpful_note": "Helpful note",

                "matches_today": "Matches today (UTC)"
            })

            st.dataframe(
                display,
                hide_index=True,
                width="stretch"
            )

            st.download_button(
                "Export error examples",
                data=display.to_csv(index=False),
                file_name="loglens_sample_errors.csv",
                mime="text/csv"
            )

    st.caption(
        "Matching uses case-insensitive text comparison "
        "against stored application logs. Saved examples "
        "do not yet retrain ML models or influence AI reports."
    )





# ==========================================
# SIDEBAR BRANDING
# ==========================================

st.sidebar.markdown("""
<div style="
    display:flex;
    align-items:center;
    gap:10px;
    padding:6px 0 12px 0;
">
    <div style="
        background:#A30B16;
        color:white;
        width:38px;
        height:38px;
        border-radius:6px;
        display:flex;
        align-items:center;
        justify-content:center;
        font-size:20px;
        font-weight:bold;
    ">
        L
    </div>
    <div>
        <div style="
            font-size:20px;
            font-weight:700;
        ">
            LogLens
        </div>
        <div style="
            font-size:12px;
            color:#666666;
        ">
            Smart Log Monitor
        </div>
    </div>
</div>
""", unsafe_allow_html=True)

st.sidebar.divider()


# ==========================================
# WORKSPACE NAVIGATION
# ==========================================

workspace_pages = [
    "Live Activity",
    "Alerts",
    "Incidents",
    "Error Patterns",
    "Sample Errors"
]

advanced_pages = [
    "Security Monitoring",
    "Live Incoming Logs",
    "Technical Incident Reports",
    "Suspicious IP Watchlist",
    "File Analysis"
]

if "active_page" not in st.session_state:
    st.session_state.active_page = "Live Activity"


def change_page(page):
    st.session_state.active_page = page


st.sidebar.caption("WORKSPACE")

for page in workspace_pages:

    st.sidebar.button(
        page,
        key=f"nav_{page}",
        type=(
            "primary"
            if st.session_state.active_page == page
            else "secondary"
        ),
        width="stretch",
        on_click=change_page,
        args=(page,)
    )

st.sidebar.divider()

with st.sidebar.expander(
    "Advanced tools",
    expanded=(
        st.session_state.active_page
        in advanced_pages
    )
):

    for page in advanced_pages:

        st.button(
            page,
            key=f"nav_{page}",
            type=(
                "primary"
                if st.session_state.active_page == page
                else "secondary"
            ),
            width="stretch",
            on_click=change_page,
            args=(page,)
        )

mode = st.session_state.active_page

st.sidebar.divider()

# ==========================================
# MONITORING SETTINGS
# ==========================================

st.sidebar.caption("MONITORING SETTINGS")

application = "All applications"

if mode in workspace_pages:

    with closing(
        sqlite3.connect(DB_PATH, timeout=10)
    ) as conn:

        apps = [
            row[0]
            for row in conn.execute("""
                SELECT DISTINCT component
                FROM live_log_entries
                WHERE component IS NOT NULL
                  AND TRIM(component) != ''
                ORDER BY component
            """)
        ]

    application = st.sidebar.selectbox(
        "App or service",
        ["All applications", *apps],
        key="workspace_application"
    )

    st.sidebar.caption(
        "Filter applies to the current page."
    )

st.sidebar.caption(
    "Analysis settings are controlled "
    "by the local worker."
)

st.sidebar.divider()

st.sidebar.markdown(
    "**Automatic dashboard refresh**"
)

st.sidebar.caption(
    "Local analysis and AI investigations"
)

# ==========================================
# PAGE ROUTING
# ==========================================

if mode == "Live Activity":

    live_activity_page(application)

elif mode == "Alerts":

    alerts_page(application)

elif mode == "Incidents":

    incidents_page(application)

elif mode == "Error Patterns":

    error_patterns_page(application)

elif mode == "Sample Errors":

    sample_errors_page(application)

elif mode == "Security Monitoring":

    security_monitoring()

elif mode == "Live Incoming Logs":

    live_incoming_logs()

elif mode == "Technical Incident Reports":

    technical_reports_page()

elif mode == "Suspicious IP Watchlist":

    ip_watchlist_page()

elif mode == "File Analysis":

    file_analysis()

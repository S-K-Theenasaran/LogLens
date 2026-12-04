import sqlite3

from contextlib import closing

import pandas as pd
import streamlit as st

from loglens.storage.database import DB_PATH

from loglens.agents.orchestrator import (
    MultiAgentOrchestrator
)

from loglens.agents.ai_diagnostic import (
    is_external_ai_enabled
)



LATEST_TECHNICAL_INCIDENT_LIMIT = 10


# ==========================================
# LOAD TECHNICAL INCIDENTS
# ==========================================

def load_technical_incidents():

    with closing(
        sqlite3.connect(DB_PATH, timeout=30)
    ) as connection:

        return pd.read_sql_query("""
            SELECT
                id,
                component,
                event_type,
                severity,
                error_fingerprint,
                first_seen,
                last_seen,
                event_count,
                description

            FROM grouped_incidents

            WHERE UPPER(TRIM(severity))
                IN ('MEDIUM', 'HIGH', 'CRITICAL')

            ORDER BY last_seen DESC, id DESC

            LIMIT ?

        """, connection, params=(
            LATEST_TECHNICAL_INCIDENT_LIMIT,
        ))


# ==========================================
# DISPLAY LIST ITEMS
# ==========================================

def display_items(items):

    if not items:

        st.caption("No information available.")

        return

    for item in items:

        st.text(f"• {item}")


# ==========================================
# DISPLAY TECHNICAL VALUE
# ==========================================

def display_value(label, value):

    st.markdown(f"**{label}**")

    if value is None or value == "":

        st.text("Not available")

    else:

        st.text(str(value))


# ==========================================
# DISPLAY DETECTION AGENT
# ==========================================

def display_detection(detection):

    st.subheader("Agent 1 — Detection")

    technical = detection.get(
        "technical_error", {}
    )

    assessment = detection.get(
        "evidence_assessment", {}
    )

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Occurrences",
        detection.get("occurrence_count", 0)
    )

    col2.metric(
        "Linked Logs",
        assessment.get("linked_original_logs", 0)
    )

    col3.metric(
        "Evidence Quality",
        assessment.get("evidence_quality", "Unknown")
    )

    display_value(
        "Exception Type",
        technical.get("exception_type")
    )

    display_value(
        "Error Code",
        technical.get("error_code")
    )

    display_value(
        "Programming Language",
        technical.get("programming_language")
    )

    display_value(
        "Source File",
        technical.get("source_file")
    )

    display_value(
        "Source Line",
        technical.get("source_line")
    )

    display_value(
        "Source Column",
        technical.get("source_column")
    )

    st.markdown("**Original Technical Error**")

    st.code(
        technical.get("message")
        or detection.get("description")
        or "No original error available.",
        language=None
    )

    stack_trace = technical.get(
        "stack_trace"
    )

    if stack_trace:

        with st.expander("View Stack Trace"):

            st.code(
                stack_trace,
                language=None
            )

    missing_fields = assessment.get(
        "missing_fields", []
    )

    if missing_fields:

        with st.expander(
            "Missing Technical Evidence"
        ):

            display_items(missing_fields)

    evidence = detection.get(
        "evidence", []
    )

    if evidence:

        with st.expander(
            "View Original Associated Logs"
        ):

            for item in evidence:

                st.caption(
                    f"Log ID: {item.get('log_id')} | "
                    f"{item.get('timestamp', '')}"
                )

                st.code(
                    item.get("raw_log")
                    or item.get("description")
                    or "No original log available.",
                    language=None
                )


# ==========================================
# DISPLAY DIAGNOSTIC AGENT
# ==========================================

def display_diagnosis(result):

    st.subheader("Agent 2 — Diagnosis")

    diagnosis = result.get(
        "diagnosis", {}
    )

    col1, col2 = st.columns(2)

    col1.metric(
        "Reasoning Mode",
        result.get("diagnosis_mode", "Unknown")
    )

    col2.metric(
        "Diagnostic Confidence",
        diagnosis.get("confidence", "Unknown")
    )

    fallback_reason = result.get(
        "fallback_reason"
    )

    if fallback_reason:

        st.caption(fallback_reason)

    display_value(
        "Specific Technical Problem",
        diagnosis.get("problem")
    )

    display_value(
        "Technical Explanation",
        diagnosis.get("explanation")
    )

    st.markdown("**Probable Root Causes**")

    display_items(
        diagnosis.get("probable_causes", [])
    )

    st.markdown("**Supporting Evidence**")

    display_items(
        diagnosis.get("supporting_evidence", [])
    )

    display_value(
        "Potential Application Impact",
        diagnosis.get("impact")
    )

    st.markdown("**Further Investigation Required**")

    display_items(
        diagnosis.get(
            "investigation_required", []
        )
    )

    st.info(
        "The underlying root cause has not "
        "been independently confirmed."
    )


# ==========================================
# DISPLAY SOLUTION AGENT
# ==========================================

def display_solution(result, verification):

    st.subheader("Agent 3 — Solution")

    solution = result.get(
        "solution", {}
    )

    st.caption(
        f"Solution mode: "
        f"{result.get('solution_mode', 'Unknown')}"
    )

    fallback_reason = result.get(
        "fallback_reason"
    )

    if fallback_reason:

        st.caption(fallback_reason)

    review_status = verification.get(
        "review_status"
    )

    if review_status not in {
        "READY_FOR_HUMAN_REVIEW",
        "NEEDS_MORE_EVIDENCE"
    }:

        st.error(
            "The proposed solution did not pass "
            "the required review. Recommendations "
            "and commands are withheld."
        )

        return

    display_value(
        "Solution Summary",
        solution.get("summary")
    )

    st.markdown("**Diagnostic Instructions**")

    display_items(
        solution.get("diagnostic_steps", [])
    )

    if review_status == "NEEDS_MORE_EVIDENCE":

        st.warning(
            "Additional technical evidence is "
            "required before recommending "
            "corrective changes."
        )

        return

    st.markdown("**Recommended Fixes**")

    display_items(
        solution.get("recommended_fixes", [])
    )

    st.markdown("**Suggested Terminal Commands**")

    commands = solution.get(
        "commands", []
    )

    reviewed_commands = verification.get(
        "command_reviews", []
    )

    if not commands:

        st.caption(
            "No specific commands could be "
            "recommended from the available evidence."
        )

    for command in commands:

        command_text = command.get("command", "")

        matching_reviews = [
            review
            for review in reviewed_commands
            if (
                review.get("command") == command_text
                and review.get("type")
                    == command.get("type")
            )
        ]

        approved_for_display = (
            matching_reviews
            and all(
                review.get("review_status")
                == "MANUAL_REVIEW_REQUIRED"
                for review in matching_reviews
            )
        )

        if not approved_for_display:

            st.warning(
                "An unreviewed or flagged "
                "command has been withheld."
            )

            continue

        with st.container(border=True):

            st.caption(
                command.get("type", "UNKNOWN")
            )

            st.text(
                command.get("purpose", "")
            )

            st.code(
                command_text,
                language="bash"
            )

            st.caption(
                "Manual review required. "
                "Run only in the correct "
                "authorized application environment."
            )

    st.markdown("**Verification Instructions**")

    display_items(
        solution.get("verification_steps", [])
    )

    st.markdown("**Precautions**")

    display_items(
        solution.get("precautions", [])
    )

    st.warning(
        "These are proposed solutions only. "
        "LogLens does not automatically "
        "execute commands or modify applications."
    )


# ==========================================
# DISPLAY VERIFICATION AGENT
# ==========================================

def display_verification(result):

    st.subheader("Agent 4 — Verification")

    status = result.get(
        "review_status", "UNKNOWN"
    )

    if status == "READY_FOR_HUMAN_REVIEW":

        st.success(
            "Ready for human review."
        )

    elif status == "NEEDS_MORE_EVIDENCE":

        st.warning(
            "Additional evidence required."
        )

    elif status == "REJECTED":

        st.error(
            "The proposed solution failed review."
        )

    else:

        st.info(
            "Verification has not been completed."
        )

    checks = result.get(
        "checks", {}
    )

    if checks:

        st.markdown("**Verification Checks**")

        for name, passed in checks.items():

            label = name.replace(
                "_", " "
            ).capitalize()

            if passed:

                st.text(f"PASS — {label}")

            else:

                st.text(f"REVIEW — {label}")

    issues = result.get(
        "issues", []
    )

    if issues:

        st.markdown("**Identified Issues**")

        display_items(issues)

    warnings = result.get(
        "warnings", []
    )

    if warnings:

        st.markdown("**Warnings**")

        display_items(warnings)

    flagged_count = result.get(
        "flagged_command_count", 0
    )

    if flagged_count:

        st.error(
            f"{flagged_count} potentially dangerous "
            "commands detected."
        )

    st.divider()

    st.text("Human approval required: Yes")

    st.text("Execution authorized: No")

    st.text("Solution independently verified: No")

    st.caption(
        "Automated review does not establish "
        "that a proposed fix is safe or effective."
    )


# ==========================================
# DISPLAY HISTORICAL SOLUTIONS
# ==========================================

def display_knowledge_base(workflow):

    st.subheader("Historical Solution Knowledge Base")

    knowledge = workflow.get(
        "knowledge_base", {}
    )

    st.caption(
        knowledge.get("message")
        or "Knowledge base was not checked."
    )

    if not knowledge.get("matched"):

        return

    record = knowledge.get(
        "record", {}
    )

    st.info(
        "A previously verified historical "
        "solution is available."
    )

    display_value(
        "Previous Incident",
        record.get("source_incident_id")
    )

    display_value(
        "Previously Applied Solution",
        record.get("solution")
    )

    display_value(
        "Previous Verification Evidence",
        record.get("verification_evidence")
    )

    display_value(
        "Verified By",
        record.get("verified_by")
    )

    display_value(
        "Verified At",
        record.get("verified_at")
    )

    st.warning(
        "Historical success does not guarantee "
        "that this solution applies to the "
        "current incident."
    )


# ==========================================
# DISPLAY COMPLETE WORKFLOW
# ==========================================

def display_workflow(workflow):

    st.divider()

    st.header("Technical Incident Report")

    status = workflow.get(
        "status", "UNKNOWN"
    )

    if status == "SUCCESS":

        st.success(
            workflow.get("message")
            or "Report ready for review."
        )

    elif status == "NEEDS_MORE_EVIDENCE":

        st.warning(
            workflow.get("message")
            or "Additional evidence required."
        )

    else:

        st.error(
            workflow.get("message")
            or "Workflow could not be completed."
        )

    col1, col2, col3, col4 = st.columns(4)

    col1.metric(
        "Affected Service",
        workflow.get("affected_service") or "Unknown"
    )

    col2.metric(
        "Severity",
        workflow.get("severity") or "Unknown"
    )

    col3.metric(
        "Agents Completed",
        f"{len(workflow.get('completed_agents', []))}/4"
    )

    col4.metric(
        "Execution Time",
        f"{workflow.get('execution_time_seconds', 0):.3f}s"
    )

    st.caption(
        f"Report generated: "
        f"{workflow.get('completed_at', '')}"
    )

    results = workflow.get(
        "agent_results", {}
    )

    detection = results.get(
        "detection", {}
    )

    diagnosis = results.get(
        "diagnosis", {}
    )

    solution = results.get(
        "solution", {}
    )

    verification = results.get(
        "verification", {}
    )

    tabs = st.tabs([
        "Detection",
        "Diagnosis",
        "Solution",
        "Verification",
        "Historical Solutions"
    ])

    with tabs[0]:

        if detection.get("status") == "SUCCESS":

            display_detection(detection)

        else:

            st.info("Detection result unavailable.")

    with tabs[1]:

        if diagnosis.get("status") == "SUCCESS":

            display_diagnosis(diagnosis)

        else:

            st.info("Diagnostic result unavailable.")

    with tabs[2]:

        if solution.get("status") == "SUCCESS":

            display_solution(
                solution,
                verification
            )

        else:

            st.info("Solution result unavailable.")

    with tabs[3]:

        display_verification(verification)

    with tabs[4]:

        display_knowledge_base(workflow)


# ==========================================
# TECHNICAL INCIDENT REPORTS PAGE
# ==========================================

def technical_reports_page():

    st.header("Technical Incident Reports")

    st.caption(
        "Multi-agent technical troubleshooting "
        "and incident investigation."
    )

    if is_external_ai_enabled():

        st.error(
            "External AI processing is enabled. "
            "Disable it before using this dashboard "
            "until external processing is authorized."
        )

        return

    st.caption(
        "Reasoning mode: LOCAL"
    )

    incidents = load_technical_incidents()

    if incidents.empty:

        st.info(
            "No technical incident groups "
            "have been recorded."
        )

        return

    st.subheader(
        f"Latest {LATEST_TECHNICAL_INCIDENT_LIMIT} "
        "Technical Incident Groups"
    )

    col1, col2, col3 = st.columns(3)

    severities = incidents["severity"].str.upper()

    col1.metric(
        "Medium",
        int((severities == "MEDIUM").sum())
    )

    col2.metric(
        "High",
        int((severities == "HIGH").sum())
    )

    col3.metric(
        "Critical",
        int((severities == "CRITICAL").sum())
    )

    st.dataframe(
        incidents[[
            "id",
            "component",
            "severity",
            "event_type",
            "event_count",
            "last_seen"
        ]],
        width="stretch",
        hide_index=True,
        column_config={
            "id": "Incident ID",
            "component": "Service",
            "severity": "Risk Level",
            "event_type": "Incident Type",
            "event_count": "Occurrences",
            "last_seen": "Last Seen (UTC)"
        }
    )

    incident_options = {
        int(row["id"]): (
            f"#{row['id']} | "
            f"{row['component']} | "
            f"{row['severity']} | "
            f"{row['event_type']}"
        )
        for _, row in incidents.iterrows()
    }

    selected_incident = st.selectbox(
        "Select an incident to investigate",
        options=list(incident_options.keys()),
        format_func=lambda item: incident_options[item],
        key="technical_selected_incident"
    )

    # ==========================================
    # OPTIONAL APPLICATION ENVIRONMENT
    # ==========================================

    environment_context = None

    with st.expander(
        "Application Environment — Optional"
    ):

        st.caption(
            "Provide accurate environment information "
            "to search previously verified solutions. "
            "Do not enter credentials or secrets."
        )

        application = st.text_input(
            "Application Name",
            key="technical_application"
        )

        application_version = st.text_input(
            "Application Version",
            key="technical_application_version"
        )

        operating_system = st.text_input(
            "Operating System",
            key="technical_operating_system"
        )

        runtime_version = st.text_input(
            "Runtime Version",
            key="technical_runtime_version"
        )

        environment = st.selectbox(
            "Environment",
            [
                "Not specified",
                "DEVELOPMENT",
                "TEST",
                "STAGING",
                "PRODUCTION"
            ],
            key="technical_environment"
        )

        if (
            application.strip()
            and application_version.strip()
            and operating_system.strip()
            and runtime_version.strip()
            and environment != "Not specified"
        ):

            environment_context = {
                "application": application.strip(),

                "application_version":
                    application_version.strip(),

                "operating_system":
                    operating_system.strip(),

                "runtime_version":
                    runtime_version.strip(),

                "environment": environment
            }

    # ==========================================
    # GENERATE TECHNICAL REPORT
    # ==========================================

    if st.button(
        "Generate Technical Report",
        type="primary",
        key="technical_generate_report"
    ):

        with st.spinner(
            "Running the multi-agent workflow..."
        ):

            workflow = MultiAgentOrchestrator().run(
                selected_incident,
                environment_context
            )

            st.session_state[
                "technical_workflow"
            ] = workflow

            st.session_state[
                "technical_workflow_context"
            ] = environment_context

    workflow = st.session_state.get(
        "technical_workflow"
    )

    saved_context = st.session_state.get(
        "technical_workflow_context"
    )

    if (
        workflow
        and workflow.get("incident_id")
            == selected_incident
        and saved_context == environment_context
    ):

        display_workflow(workflow)

    else:

        st.caption(
            "Generate a technical report to "
            "investigate the selected incident."
        )
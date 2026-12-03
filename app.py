import streamlit as st
import pandas as pd
import tempfile
import sqlite3
from pathlib import Path

from loglens.pipeline import run_pipeline

from loglens.storage.database import (
    DB_PATH,
    initialize_database,
    load_live_predictions,
)

from loglens.incidents.live_incident_grouper import (
    group_live_incidents,
)
from loglens.security.storage import (
    initialize_security_database,
    load_security_events,
)
from loglens.security.heartbeat_monitor import (
    initialize_heartbeat_monitor,
    load_backend_status,
)

st.set_page_config(
    page_title="LogLens",
    page_icon="🔍",
    layout="wide",
)

initialize_database()
initialize_security_database()
initialize_heartbeat_monitor()
st.title("🔍 LogLens")

st.subheader(
    "Explainable ML for Server Log Anomaly Detection"
)


def load_live_explanations(window_size="10s"):
    """Retrieve stored anomaly explanations."""

    with sqlite3.connect(DB_PATH) as connection:
        explanations = pd.read_sql_query("""
            SELECT
                window_start,
                feature,
                observed_count,
                baseline_average,
                difference,
                explanation
            FROM live_explanations
            WHERE window_size = ?
            ORDER BY window_start DESC
        """, connection, params=(window_size,))

    return explanations


@st.fragment(run_every="5s")
def live_monitoring():

    st.header("Live Monitoring")

    st.caption(
        "Automatically refreshes every 5 seconds. "
        "All timestamps are in UTC."
    )

    predictions = load_live_predictions()
    incidents = group_live_incidents()
    explanations = load_live_explanations()

    if predictions.empty:
        st.info("Waiting for prediction results...")
        return

    total = len(predictions)

    anomalies = int(
        predictions["is_anomaly"].sum()
    )

    normal = total - anomalies

    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Analyzed Windows", total)
    col2.metric("Normal Windows", normal)
    col3.metric("Anomalous Windows", anomalies)
    col4.metric("Detected Incidents", len(incidents))

    st.caption(
        f"Last analyzed window: {predictions.index.max()} UTC"
    )

    st.divider()

    st.subheader("Model Detection Summary")

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Isolation Forest Anomalies",
        int(predictions["isolation_anomaly"].sum()),
    )

    col2.metric(
        "LOF Anomalies",
        int(predictions["lof_anomaly"].sum()),
    )

    col3.metric(
        "Model Agreement",
        f"{predictions['model_agreement'].mean() * 100:.1f}%",
    )

    st.subheader("Recent Prediction History")

    st.dataframe(
        predictions.tail(100).sort_index(ascending=False),
        width="stretch",
    )

    st.subheader("Anomaly Score History")

    chart1, chart2 = st.columns(2)

    with chart1:
        st.write("Isolation Forest")

        st.line_chart(
            predictions.tail(100)["isolation_score"]
        )

    with chart2:
        st.write("Local Outlier Factor")

        st.line_chart(
            predictions.tail(100)["lof_score"]
        )

    st.caption(
        "Model scores have different scales "
        "and should be interpreted separately."
    )

    st.divider()

    st.subheader("Detected Incidents")

    if incidents.empty:
        st.success("No anomalous incidents recorded.")

    else:
        st.dataframe(
            incidents.sort_values(
                "start_time",
                ascending=False,
            ),
            width="stretch",
            hide_index=True,
        )

    st.subheader("Anomaly Explanations")

    if explanations.empty:
        st.info("No stored explanations available.")

    else:
        st.dataframe(
            explanations.head(100),
            width="stretch",
            hide_index=True,
        )

    st.caption(
        "Explanations identify deviations from historical "
        "training averages, not confirmed root causes."
    )


def file_analysis():

    st.header("File Analysis")

    st.write(
        "Upload a server log file to detect unusual activity "
        "using Isolation Forest and Local Outlier Factor."
    )

    uploaded_file = st.file_uploader(
        "Upload a server log file",
        type=["log", "txt"],
    )

    if uploaded_file is not None:

        with tempfile.TemporaryDirectory() as temp_dir:

            safe_filename = Path(uploaded_file.name).name

            file_path = Path(temp_dir) / safe_filename

            file_path.write_bytes(uploaded_file.getvalue())

            try:
                with st.spinner("Analyzing server logs..."):
                    results = run_pipeline(str(file_path))

                isolation_results = results["isolation_results"]
                lof_results = results["lof_results"]

                st.success("Log analysis completed!")

                col1, col2, col3 = st.columns(3)

                col1.metric(
                    "Analyzed Windows",
                    len(results["test_features"]),
                )

                col2.metric(
                    "Isolation Forest Anomalies",
                    int(isolation_results["is_anomaly"].sum()),
                )

                col3.metric(
                    "LOF Anomalies",
                    int(lof_results["is_anomaly"].sum()),
                )

                st.subheader("Isolation Forest Results")

                st.dataframe(
                    isolation_results,
                    width="stretch",
                )

                st.subheader("Local Outlier Factor Results")

                st.dataframe(
                    lof_results,
                    width="stretch",
                )

                st.subheader("Detected Incidents")

                st.write("Isolation Forest Incidents")

                st.dataframe(
                    results["isolation_incidents"],
                    width="stretch",
                )

                st.write("Local Outlier Factor Incidents")

                st.dataframe(
                    results["lof_incidents"],
                    width="stretch",
                )

                st.subheader("Anomaly Explanations")

                st.write("Isolation Forest Explanations")

                st.dataframe(
                    results["isolation_explanations"],
                    width="stretch",
                )

                st.write("Local Outlier Factor Explanations")

                st.dataframe(
                    results["lof_explanations"],
                    width="stretch",
                )

                st.caption(
                    "Explanations show differences from "
                    "training averages, not exact causes."
                )

                st.subheader("Anomaly Score History")

                chart1, chart2 = st.columns(2)

                with chart1:
                    st.write("Isolation Forest")

                    st.line_chart(
                        isolation_results["anomaly_score"]
                    )

                with chart2:
                    st.write("Local Outlier Factor")

                    st.line_chart(
                        lof_results["anomaly_score"]
                    )

                st.info(
                    "Model scores have different scales."
                )

            except Exception as error:
                st.error(f"Analysis failed: {error}")
@st.fragment(run_every="5s")
def security_monitoring():

    st.header("Security and Failure Monitoring")

    st.caption(
        "Automatically refreshes every 5 seconds. "
        "All timestamps are in UTC."
    )

    events = load_security_events()
    st.subheader("Connected Backend Services")

    backends = load_backend_status()

    online = int(
        (backends["status"] == "ONLINE").sum()
    )

    unreachable = int(
        (backends["status"] == "UNREACHABLE").sum()
    )

    col1, col2, col3 = st.columns(3)

    col1.metric("Registered Services", len(backends))
    col2.metric("Online", online)
    col3.metric("Unreachable", unreachable)

    if backends.empty:
        st.info("Waiting for backend heartbeats.")
    else:
        st.dataframe(
            backends,
            width="stretch",
            hide_index=True,
        )

    st.divider()
    if events.empty:
        st.info("Waiting for security events...")
        return

    counts = events["severity"].value_counts()

    col1, col2, col3, col4, col5 = st.columns(5)

    col1.metric("Total Events", len(events))
    col2.metric("Low", int(counts.get("LOW", 0)))
    col3.metric("Medium", int(counts.get("MEDIUM", 0)))
    col4.metric("High", int(counts.get("HIGH", 0)))
    col5.metric("Critical", int(counts.get("CRITICAL", 0)))

    st.divider()

    st.subheader("Severity Distribution")

    severity_counts = counts.reindex(
        ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        fill_value=0,
    )

    st.bar_chart(severity_counts)

    st.subheader("Potential Brute-Force Attacks")

    threats = events[
        events["event_type"] == "POTENTIAL_BRUTE_FORCE"
    ]

    if threats.empty:
        st.success("No potential brute-force attacks detected.")

    else:
        st.dataframe(
            threats[[
                "timestamp",
                "source_ip",
                "failed_attempts",
                "severity",
                "description",
            ]],
            hide_index=True,
            width="stretch",
        )

    st.divider()

    st.subheader("High and Critical Events")

    urgent = events[
        events["severity"].isin(["HIGH", "CRITICAL"])
    ]

    if urgent.empty:
        st.success("No high or critical events detected.")

    else:
        st.dataframe(
            urgent.drop(columns=["slack_sent"]),
            hide_index=True,
            width="stretch",
        )

    st.subheader("Security Event History")

    selected = st.multiselect(
        "Filter by severity",
        ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=["LOW", "MEDIUM", "HIGH", "CRITICAL"],
    )

    filtered = events[
        events["severity"].isin(selected)
    ]

    st.dataframe(
        filtered.head(200),
        hide_index=True,
        width="stretch",
    )

    st.caption(
        "Security detections indicate potential threats, "
        "not confirmed attacks or attacker identities."
    )

# Dashboard navigation

st.sidebar.title("LogLens Navigation")

mode = st.sidebar.radio(
    "Select monitoring mode",
    [
        "Live Monitoring",
        "Security Monitoring",
        "File Analysis",
    ],
)

st.sidebar.divider()

st.sidebar.caption("LogLens Monitoring System")

if mode == "Live Monitoring":
    live_monitoring()

elif mode == "Security Monitoring":
    security_monitoring()

else:
    file_analysis()
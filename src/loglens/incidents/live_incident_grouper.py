import pandas as pd

from loglens.storage.database import load_live_predictions


def group_live_incidents(window_size="10s"):
    """Group consecutive anomalous windows into incidents."""

    predictions = load_live_predictions(window_size)

    anomalies = predictions[
        predictions["is_anomaly"] == 1
    ].sort_index()

    columns = [
        "incident_id",
        "start_time",
        "end_time",
        "anomaly_windows",
        "peak_isolation_score",
        "peak_lof_score",
    ]

    if anomalies.empty:
        return pd.DataFrame(columns=columns)

    window_duration = pd.Timedelta(window_size)

    groups = (
        anomalies.index.to_series().diff()
        > window_duration
    ).cumsum()

    incidents = []

    for _, group in anomalies.groupby(groups):

        start_time = group.index.min()

        incidents.append({
            "incident_id": (
                f"INC-{start_time.strftime('%Y%m%d%H%M%S')}"
                f"-{window_size}"
            ),
            "start_time": start_time,
            "end_time": group.index.max() + window_duration,
            "anomaly_windows": len(group),
            "peak_isolation_score": float(
                group["isolation_score"].max()
            ),
            "peak_lof_score": float(
                group["lof_score"].max()
            ),
        })

    return pd.DataFrame(incidents, columns=columns)
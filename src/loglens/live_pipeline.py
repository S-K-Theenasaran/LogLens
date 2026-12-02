import pandas as pd

from loglens.storage.database import load_live_logs
from loglens.pipeline import split_logs_by_time
from loglens.explainability.explainer import ( explain_anomalies )
from loglens.parsing.template_miner import (
    fit_template_miner,
    transform_log_templates,
)

from loglens.features.window_features import (
    build_window_features,
)

from loglens.models.isolation_forest import (
    train_isolation_forest,
    predict_anomalies,
)

from loglens.models.local_outlier_factor import (
    train_lof,
    predict_lof,
)
def prepare_live_logs(
    window_size="10s",
    train_ratio=0.8,
):
    """Prepare stored live logs for machine learning."""

    logs = load_live_logs()

    if logs.empty:
        raise ValueError("No live logs available.")

    # Exclude incomplete time windows.
    cutoff = pd.Timestamp.now(tz="UTC").tz_localize(None)
    cutoff = cutoff.floor(window_size)

    logs = logs[logs["timestamp"] < cutoff].copy()

    if logs.empty:
        raise ValueError("No completed log windows available.")

    # Split logs chronologically.
    train_logs, test_logs = split_logs_by_time(
        logs,
        train_ratio=train_ratio,
        window_size=window_size,
    )

    return train_logs, test_logs\

def prepare_live_templates(train_logs, test_logs):
      """Learn and match live log templates."""

      miner = fit_template_miner(train_logs)

      train_logs = transform_log_templates(
        train_logs, miner
    )

      test_logs = transform_log_templates(
        test_logs, miner
    )

      template_ids = sorted(
        cluster.cluster_id
        for cluster in miner.drain.clusters
    )

      return train_logs, test_logs, template_ids

def prepare_live_features(
    train_logs,
    test_logs,
    template_ids,
    window_size="10s",
):
    """Extract aligned training and testing features."""

    train_features = build_window_features(
        train_logs,
        window_size=window_size,
        template_ids=template_ids,
        include_empty_windows=False,
    )

    test_features = build_window_features(
        test_logs,
        window_size=window_size,
        template_ids=template_ids,
        include_empty_windows=False,
    )

    if len(train_features) < 3:
        raise ValueError(
            "At least three training windows are required."
        )

    return train_features, test_features

def run_live_isolation_forest(train_features, test_features):
    """Train Isolation Forest and detect anomalous windows."""

    model = train_isolation_forest(
        train_features,
        contamination=0.05,
        random_state=42,
    )

    results = predict_anomalies(
        model,
        test_features,
    )

    return model, results

def run_live_lof(train_features, test_features):
    """Train LOF and detect anomalous windows."""

    model, scaler = train_lof(
        train_features,
        n_neighbors=20,
        contamination=0.05,
    )

    results = predict_lof(
        model,
        scaler,
        test_features,
    )

    return model, scaler, results

def run_live_pipeline(
    window_size="10s",
    train_ratio=0.8,
):
    """Run both anomaly detection models."""

    # Step 1: Load and split logs.
    train_logs, test_logs = prepare_live_logs(
        window_size=window_size,
        train_ratio=train_ratio,
    )

    # Step 2: Process templates.
    train_logs, test_logs, template_ids = (
        prepare_live_templates(train_logs, test_logs)
    )

    # Step 3: Extract numerical features.
    train_features, test_features = prepare_live_features(
        train_logs,
        test_logs,
        template_ids,
        window_size=window_size,
    )

    # Step 4: Isolation Forest.
    isolation_model, isolation_results = (
        run_live_isolation_forest(
            train_features, test_features
        )
    )

    # Step 5: Local Outlier Factor.
    lof_model, lof_scaler, lof_results = run_live_lof(
        train_features, test_features
    )

    # Step 6: Combine predictions.
    combined_results = pd.DataFrame(
        index=test_features.index
    )

    combined_results["isolation_anomaly"] = (
        isolation_results["is_anomaly"]
    )

    combined_results["lof_anomaly"] = (
        lof_results["is_anomaly"]
    )

    combined_results["isolation_score"] = (
        isolation_results["anomaly_score"]
    )

    combined_results["lof_score"] = (
        lof_results["anomaly_score"]
    )

    combined_results["is_anomaly"] = (
        (combined_results["isolation_anomaly"] == 1)
        | (combined_results["lof_anomaly"] == 1)
    ).astype(int)

    combined_results["model_agreement"] = (
        combined_results["isolation_anomaly"]
        == combined_results["lof_anomaly"]
    )

    return {
        "train_features": train_features,
        "test_features": test_features,
        "isolation_model": isolation_model,
        "lof_model": lof_model,
        "lof_scaler": lof_scaler,
        "isolation_results": isolation_results,
        "lof_results": lof_results,
        "combined_results": combined_results,
    }

def train_live_models(window_size="10s", train_ratio=0.8):
    """Train reusable models for continuous monitoring."""

    train_logs, _ = prepare_live_logs(
        window_size=window_size,
        train_ratio=train_ratio,
    )

    miner = fit_template_miner(train_logs)

    train_logs = transform_log_templates(
        train_logs, miner
    )

    template_ids = sorted(
        cluster.cluster_id
        for cluster in miner.drain.clusters
    )

    train_features = build_window_features(
        train_logs,
        window_size=window_size,
        template_ids=template_ids,
        include_empty_windows=False,
    )

    if len(train_features) < 3:
        raise ValueError("Insufficient training windows.")

    isolation_model = train_isolation_forest(
        train_features
    )

    lof_model, lof_scaler = train_lof(
        train_features
    )

    return {
        "miner": miner,
        "template_ids": template_ids,
        "train_features": train_features,
        "isolation_model": isolation_model,
        "lof_model": lof_model,
        "lof_scaler": lof_scaler,
        "window_size": window_size,
    }



def predict_live_logs(logs, trained):
    """Analyze new logs using previously trained models."""

    if logs.empty:
        raise ValueError("No logs available for prediction.")

    # Match previously learned templates.
    logs = transform_log_templates(
        logs,
        trained["miner"],
    )

    # Extract numerical features.
    features = build_window_features(
        logs,
        window_size=trained["window_size"],
        template_ids=trained["template_ids"],
        include_empty_windows=False,
    )

    # Ensure feature columns match training.
    features = features.reindex(
        columns=trained["train_features"].columns,
        fill_value=0,
    )

    # Isolation Forest predictions.
    isolation_results = predict_anomalies(
        trained["isolation_model"],
        features,
    )

    # LOF predictions.
    lof_results = predict_lof(
        trained["lof_model"],
        trained["lof_scaler"],
        features,
    )

    # Combine predictions.
    results = features.copy()
    results["isolation_anomaly"] = (
        isolation_results["is_anomaly"]
    )

    results["lof_anomaly"] = (
        lof_results["is_anomaly"]
    )

    results["isolation_score"] = (
        isolation_results["anomaly_score"]
    )

    results["lof_score"] = (
        lof_results["anomaly_score"]
    )

    results["is_anomaly"] = (
        (results["isolation_anomaly"] == 1)
        | (results["lof_anomaly"] == 1)
    ).astype(int)

    results["model_agreement"] = (
        results["isolation_anomaly"]
        == results["lof_anomaly"]
    )

    return results

def explain_live_predictions(results, trained):
    """Explain automatically detected live anomalies."""

    explanations = explain_anomalies(
        train_features=trained["train_features"],
        anomaly_results=results,
        top_n=3,
    )

    return explanations

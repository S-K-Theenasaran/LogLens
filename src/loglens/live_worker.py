import time

import pandas as pd

from loglens.storage.database import (
    initialize_database,
    load_live_logs,
    save_live_predictions,
    save_live_explanations,
)

from loglens.live_pipeline import (
    train_live_models,
    predict_live_logs,
    explain_live_predictions,
)


def start_live_worker(
    window_size="10s",
    poll_interval=5,
):
    """Continuously analyze, explain and store live predictions."""

    initialize_database()

    print("Training anomaly detection models...")

    trained = train_live_models(
        window_size=window_size
    )

    print("Models trained successfully.")

    last_processed = (
        pd.Timestamp.now(tz="UTC")
        .tz_localize(None)
        .ceil(window_size)
    )

    print("Live anomaly detection started.")

    try:
        while True:
            logs = load_live_logs()

            cutoff = (
                pd.Timestamp.now(tz="UTC")
                .tz_localize(None)
                .floor(window_size)
            )

            new_logs = logs[
                (logs["timestamp"] >= last_processed)
                & (logs["timestamp"] < cutoff)
            ].copy()

            if not new_logs.empty:

                # Generate predictions.
                results = predict_live_logs(
                    new_logs,
                    trained,
                )

                # Generate anomaly explanations.
                explanations = explain_live_predictions(
                    results,
                    trained,
                )

                # Store predictions.
                save_live_predictions(
                    results,
                    window_size,
                )

                # Store explanations.
                if not explanations.empty:
                    save_live_explanations(
                        explanations,
                        window_size,
                    )

                # Display prediction results.
                print("\nNew prediction results:")

                print(results[[
                    "isolation_anomaly",
                    "lof_anomaly",
                    "isolation_score",
                    "lof_score",
                    "is_anomaly",
                    "model_agreement",
                ]].to_string())

                print(
                    "Detected anomalies:",
                    results["is_anomaly"].sum()
                )

                print("Prediction results saved successfully.")

                if not explanations.empty:
                    print("\nAnomaly explanations:")
                    print(explanations.to_string(index=False))
                    print("Explanations saved successfully.")

                last_processed = (
                    results.index.max()
                    + pd.Timedelta(window_size)
                )

            time.sleep(poll_interval)

    except KeyboardInterrupt:
        print("\nLive worker stopped.")


if __name__ == "__main__":
    start_live_worker()
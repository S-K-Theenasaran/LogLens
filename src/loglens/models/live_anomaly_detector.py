import numpy as np
import pandas as pd

from loglens.features.live_features import (
    FEATURE_COLUMNS,
    get_model_features
)

from loglens.models.isolation_forest import (
    train_isolation_forest,
    predict_anomalies
)

from loglens.models.local_outlier_factor import (
    train_lof,
    predict_lof
)


# ==========================================
# DETECTION CONFIGURATION
# ==========================================

MIN_TRAINING_WINDOWS = 20

MAX_TRAINING_WINDOWS = 500

SENSITIVITY_LEVELS = {
    "LOW": 0.01,
    "MEDIUM": 0.05,
    "HIGH": 0.10
}


class LiveAnomalyDetector:

    def __init__(self, sensitivity="MEDIUM"):

        sensitivity = str(
            sensitivity
        ).strip().upper()

        if sensitivity not in SENSITIVITY_LEVELS:

            raise ValueError(
                "Sensitivity must be LOW, MEDIUM or HIGH."
            )

        self.sensitivity = sensitivity

        self.contamination = SENSITIVITY_LEVELS[
            sensitivity
        ]

        self.models = {}

    # ==========================================
    # TRAIN APPLICATION MODELS
    # ==========================================

    def train_application(self, component, features):

        application_features = features[
            features["component"] == component
        ].copy()

        application_features = (
            application_features
            .sort_values("timestamp")
            .drop_duplicates(subset=["timestamp"])
            .tail(MAX_TRAINING_WINDOWS)
        )

        if len(application_features) < MIN_TRAINING_WINDOWS:

            return {
                "status": "INSUFFICIENT_BASELINE",
                "component": component,
                "available_windows": len(
                    application_features
                ),
                "required_windows": MIN_TRAINING_WINDOWS
            }

        model_features = get_model_features(
            application_features
        )

        if not np.isfinite(
            model_features.to_numpy()
        ).all():

            raise ValueError(
                "Training features contain invalid values."
            )

        # Train Isolation Forest.

        isolation_model = train_isolation_forest(
            model_features,
            contamination=self.contamination,
            random_state=42
        )

        # Train Local Outlier Factor.

        lof_model, lof_scaler = train_lof(
            model_features,
            n_neighbors=20,
            contamination=self.contamination
        )

        # Preserve baseline information for
        # human-readable anomaly explanations.

        self.models[component] = {

            "isolation_model": isolation_model,

            "lof_model": lof_model,

            "lof_scaler": lof_scaler,

            "training_windows": len(model_features),

            "trained_until": (
                application_features["timestamp"].max()
            ),

            "baseline_median": (
                model_features.median().to_dict()
            ),

            "baseline_upper": (
                model_features.quantile(0.95).to_dict()
            )
        }

        return {
            "status": "TRAINED",
            "component": component,
            "training_windows": len(model_features),
            "sensitivity": self.sensitivity
        }

    # ==========================================
    # TRAIN ALL APPLICATIONS
    # ==========================================

    def train(self, features):

        results = []

        for component in sorted(
            features["component"].unique()
        ):

            result = self.train_application(
                component,
                features
            )

            results.append(result)

        return results

    # ==========================================
    # GENERATE HUMAN-READABLE EXPLANATIONS
    # ==========================================

    def explain_activity(self, window, baseline):

        reasons = []

        descriptions = {

            "total_logs": (
                "Unusually high log activity"
            ),

            "warning_count": (
                "Increase in warning messages"
            ),

            "error_count": (
                "Increase in application errors"
            ),

            "critical_count": (
                "Increase in critical failures"
            ),

            "unknown_pattern_count": (
                "Previously unfamiliar log patterns"
            ),

            "unique_pattern_count": (
                "Increase in distinct log patterns"
            )
        }

        upper = baseline["baseline_upper"]

        for field, description in descriptions.items():

            observed = float(window[field])

            expected_upper = float(
                upper.get(field, 0)
            )

            if (
                observed > expected_upper
                and observed > 0
            ):

                reasons.append({

                    "description": description,

                    "observed": observed,

                    "baseline_upper": expected_upper
                })

        for field, description in [

            (
                "error_ratio",
                "Higher proportion of application errors"
            ),

            (
                "warning_ratio",
                "Higher proportion of warnings"
            ),

            (
                "unknown_pattern_ratio",
                "Higher proportion of unfamiliar patterns"
            )
        ]:

            observed = float(window[field])

            expected_upper = float(
                upper.get(field, 0)
            )

            if observed > expected_upper + 0.05:

                reasons.append({

                    "description": description,

                    "observed": observed,

                    "baseline_upper": expected_upper
                })

        return reasons

    # ==========================================
    # CLASSIFY DETECTED ACTIVITY
    # ==========================================

    @staticmethod
    def classify_activity(
        isolation_anomaly,
        lof_anomaly
    ):

        if isolation_anomaly and lof_anomaly:

            return "STRONG_ANOMALY_SIGNAL"

        if isolation_anomaly or lof_anomaly:

            return "UNUSUAL_ACTIVITY"

        return "NORMAL"

    # ==========================================
    # GENERATE CUSTOMER SUMMARY
    # ==========================================

    @staticmethod
    def build_summary(
        component,
        classification,
        reasons
    ):

        if classification == "NORMAL":

            return (
                f"No unusual activity detected "
                f"for {component} in this window."
            )

        if classification == "INSUFFICIENT_BASELINE":

            return (
                f"LogLens is still learning the "
                f"normal activity of {component}."
            )

        summary = (
            f"Unusual activity detected in "
            f"the {component} application."
        )

        if reasons:

            descriptions = [

                reason["description"]

                for reason in reasons[:3]
            ]

            summary += (
                " Observed changes include: "
                + "; ".join(descriptions)
                + "."
            )

        else:

            summary += (
                " The combination of log activity "
                "features differs from the learned "
                "application baseline."
            )

        return summary

    # ==========================================
    # ANALYZE APPLICATION WINDOWS
    # ==========================================

    def analyze(self, features):

        results = []

        ordered = features.sort_values(
            ["timestamp", "component"]
        )

        for component, windows in ordered.groupby(
            "component"
        ):

            baseline = self.models.get(component)

            # Do not classify untrained applications
            # as normal or anomalous.

            if baseline is None:

                for _, window in windows.iterrows():

                    results.append({

                        "timestamp": window["timestamp"],

                        "component": component,

                        "classification": (
                            "INSUFFICIENT_BASELINE"
                        ),

                        "is_anomaly": None,

                        "summary": self.build_summary(
                            component,
                            "INSUFFICIENT_BASELINE",
                            []
                        ),

                        "reasons": []
                    })

                continue

            # Never evaluate windows used during
            # training as unseen live windows.

            windows = windows[
                windows["timestamp"]
                > baseline["trained_until"]
            ].copy()

            if windows.empty:
                continue

            model_features = get_model_features(
                windows
            )

            if not np.isfinite(
                model_features.to_numpy()
            ).all():

                raise ValueError(
                    "Prediction features contain invalid values."
                )

            isolation_results = predict_anomalies(
                baseline["isolation_model"],
                model_features
            )

            lof_results = predict_lof(
                baseline["lof_model"],
                baseline["lof_scaler"],
                model_features
            )

            for position, (_, window) in enumerate(
                windows.iterrows()
            ):

                isolation_anomaly = bool(
                    isolation_results.iloc[position][
                        "is_anomaly"
                    ]
                )

                lof_anomaly = bool(
                    lof_results.iloc[position][
                        "is_anomaly"
                    ]
                )

                classification = self.classify_activity(
                    isolation_anomaly,
                    lof_anomaly
                )

                is_anomaly = (
                    isolation_anomaly or lof_anomaly
                )

                reasons = (

                    self.explain_activity(
                        window,
                        baseline
                    )

                    if is_anomaly

                    else []
                )

                results.append({

                    "timestamp": window["timestamp"],

                    "component": component,

                    "classification": classification,

                    "is_anomaly": is_anomaly,

                    "isolation_anomaly": isolation_anomaly,

                    "lof_anomaly": lof_anomaly,

                    "isolation_score": float(
                        isolation_results.iloc[position][
                            "anomaly_score"
                        ]
                    ),

                    "lof_score": float(
                        lof_results.iloc[position][
                            "anomaly_score"
                        ]
                    ),

                    "total_logs": int(
                        window["total_logs"]
                    ),

                    "error_count": int(
                        window["error_count"]
                    ),

                    "critical_count": int(
                        window["critical_count"]
                    ),

                    "unknown_pattern_count": int(
                        window["unknown_pattern_count"]
                    ),

                    "summary": self.build_summary(
                        component,
                        classification,
                        reasons
                    ),

                    "reasons": reasons,

                    "root_cause_confirmed": False
                })

        return results

    # ==========================================
    # LOAD TRAINING STATUS
    # ==========================================

    def get_training_status(self):

        return {

            component: {

                "training_windows": model[
                    "training_windows"
                ],

                "trained_until": model[
                    "trained_until"
                ],

                "sensitivity": self.sensitivity
            }

            for component, model in self.models.items()
        }
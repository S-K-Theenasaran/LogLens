import numpy as np

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.preprocessing import StandardScaler


MIN_WINDOWS = 20
MAX_WINDOWS = 500

SENSITIVITY = {
    "conservative": 0.01,
    "balanced": 0.05,
    "sensitive": 0.10,
}


def vector(window):

    total = window["totalLogs"]

    if total <= 0:
        raise ValueError(
            "Empty windows cannot be classified"
        )

    return [
        total,
        window["infoCount"],
        window["warningCount"],
        window["errorCount"],
        window["criticalCount"],
        window["debugCount"],
        window["errorCount"] / total,
        window["warningCount"] / total,
    ]


def analyse_application(
    history,
    current,
    sensitivity="balanced",
):

    if sensitivity not in SENSITIVITY:
        raise ValueError("Invalid sensitivity")

    if current["totalLogs"] <= 0:
        raise ValueError(
            "Empty windows cannot be classified"
        )

    # Use only older windows belonging to this application.

    older = {
        row["start"]: row

        for row in history

        if row["application"] == current["application"]
        and row["start"] < current["start"]
        and row["totalLogs"] > 0
    }

    baseline = [
        older[key]
        for key in sorted(older)
    ][-MAX_WINDOWS:]

    result = {
        "application": current["application"],
        "windowStart": current["start"],
        "logsChecked": current["totalLogs"],
        "errors": current["errorCount"],
        "trainingWindows": len(baseline),
        "requiredWindows": MIN_WINDOWS,
        "isAnomaly": None,
        "classification": "INSUFFICIENT_BASELINE",
        "reasons": [],
    }

    if len(baseline) < MIN_WINDOWS:
        return result

    # Build numerical features.

    X = np.asarray(
        [vector(row) for row in baseline],
        dtype=float,
    )

    sample = np.asarray(
        [vector(current)],
        dtype=float,
    )

    if not (
        np.isfinite(X).all()
        and np.isfinite(sample).all()
    ):
        raise ValueError("Invalid window features")

    contamination = SENSITIVITY[sensitivity]

    # Isolation Forest.

    isolation = IsolationForest(
        contamination=contamination,
        random_state=42,
        n_jobs=1,
    ).fit(X)

    # Local Outlier Factor.

    scaler = StandardScaler().fit(X)

    lof = LocalOutlierFactor(
        n_neighbors=min(20, len(X) - 1),
        contamination=contamination,
        novelty=True,
        n_jobs=1,
    ).fit(scaler.transform(X))

    iso_hit = bool(
        isolation.predict(sample)[0] == -1
    )

    lof_hit = bool(
        lof.predict(
            scaler.transform(sample)
        )[0] == -1
    )

    # Combine both model predictions.

    classification = (
        "STRONG_ANOMALY_SIGNAL"
        if iso_hit and lof_hit
        else "UNUSUAL_ACTIVITY"
        if iso_hit or lof_hit
        else "NORMAL"
    )

    result.update(
        classification=classification,
        isAnomaly=iso_hit or lof_hit,
        isolationAnomaly=iso_hit,
        lofAnomaly=lof_hit,
    )

    # Generate human-readable evidence.

    if result["isAnomaly"]:

        upper = np.quantile(X, 0.95, axis=0)

        descriptions = {
            0: "Unusually high log activity",
            2: "Increase in warnings",
            3: "Increase in application errors",
            4: "Increase in critical failures",
            6: "Higher proportion of errors",
            7: "Higher proportion of warnings",
        }
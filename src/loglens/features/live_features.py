import pandas as pd


SUPPORTED_INTERVALS = {1, 5, 15}

ERROR_LEVELS = {
    "ERROR",
    "SEVERE",
    "CRITICAL",
    "FATAL"
}

CRITICAL_LEVELS = {
    "CRITICAL",
    "FATAL"
}

FEATURE_COLUMNS = [
    "total_logs",
    "info_count",
    "warning_count",
    "error_count",
    "critical_count",
    "debug_count",
    "error_ratio",
    "warning_ratio",
    "unique_pattern_count",
    "unknown_pattern_count",
    "unknown_pattern_ratio"
]


# ==========================================
# BUILD LIVE WINDOW FEATURES
# ==========================================

def build_live_features(
    logs,
    interval_minutes=5,
    known_template_ids=None,
    now=None
):

    if interval_minutes not in SUPPORTED_INTERVALS:

        raise ValueError(
            "Supported intervals are 1, 5 and 15 minutes."
        )

    required = {
        "timestamp",
        "component",
        "level",
        "template_id"
    }

    missing = required - set(logs.columns)

    if missing:

        raise ValueError(
            f"Missing required columns: {sorted(missing)}"
        )

    output_columns = [
        "timestamp",
        "component",
        *FEATURE_COLUMNS
    ]

    if logs.empty:

        return pd.DataFrame(
            columns=output_columns
        )

    data = logs.copy()

    # Normalize timestamps to UTC.

    data["timestamp"] = pd.to_datetime(
        data["timestamp"],
        utc=True,
        errors="coerce"
    )

    data = data.dropna(
        subset=["timestamp", "component"]
    )

    data["component"] = (
        data["component"]
        .astype(str)
        .str.strip()
    )

    data = data[
        data["component"] != ""
    ].copy()

    data["level"] = (
        data["level"]
        .fillna("UNKNOWN")
        .astype(str)
        .str.strip()
        .str.upper()
        .replace({"WARN": "WARNING"})
    )

    # Identify the current incomplete window.

    current_time = (
        pd.Timestamp.now(tz="UTC")
        if now is None
        else pd.to_datetime(now, utc=True)
    )

    window_size = f"{interval_minutes}min"

    current_window = current_time.floor(
        window_size
    )

    # Exclude incomplete and future windows.

    data = data[
        data["timestamp"] < current_window
    ].copy()

    if data.empty:

        return pd.DataFrame(
            columns=output_columns
        )

    # ======================================
    # SEVERITY FEATURES
    # ======================================

    data["is_info"] = (
        data["level"] == "INFO"
    ).astype(int)

    data["is_warning"] = (
        data["level"] == "WARNING"
    ).astype(int)

    data["is_error"] = (
        data["level"].isin(ERROR_LEVELS)
    ).astype(int)

    data["is_critical"] = (
        data["level"].isin(CRITICAL_LEVELS)
    ).astype(int)

    data["is_debug"] = (
        data["level"] == "DEBUG"
    ).astype(int)

    # ======================================
    # TEMPLATE FEATURES
    # ======================================

    unknown = (
        data["template_id"].isna()
        | (data["template_id"] == -1)
    )

    if known_template_ids is not None:

        unknown = (
            unknown
            | ~data["template_id"].isin(
                known_template_ids
            )
        )

    data["is_unknown"] = unknown.astype(int)

    data["known_pattern"] = data[
        "template_id"
    ].where(~unknown)

    # ======================================
    # GROUP BY APPLICATION AND TIME WINDOW
    # ======================================

    features = data.groupby(
        [
            "component",
            pd.Grouper(
                key="timestamp",
                freq=window_size
            )
        ],
        sort=True
    ).agg(

        total_logs=(
            "level", "size"
        ),

        info_count=(
            "is_info", "sum"
        ),

        warning_count=(
            "is_warning", "sum"
        ),

        error_count=(
            "is_error", "sum"
        ),

        critical_count=(
            "is_critical", "sum"
        ),

        debug_count=(
            "is_debug", "sum"
        ),

        unique_pattern_count=(
            "known_pattern", "nunique"
        ),

        unknown_pattern_count=(
            "is_unknown", "sum"
        )

    ).reset_index()

    # ======================================
    # CALCULATE RATIOS
    # ======================================

    features["error_ratio"] = (
        features["error_count"]
        / features["total_logs"]
    )

    features["warning_ratio"] = (
        features["warning_count"]
        / features["total_logs"]
    )

    features["unknown_pattern_ratio"] = (
        features["unknown_pattern_count"]
        / features["total_logs"]
    )

    return (
        features[output_columns]
        .sort_values(
            ["timestamp", "component"]
        )
        .reset_index(drop=True)
    )


# ==========================================
# EXTRACT NUMERICAL MODEL INPUT
# ==========================================

def get_model_features(features):

    missing = (
        set(FEATURE_COLUMNS)
        - set(features.columns)
    )

    if missing:

        raise ValueError(
            f"Missing model features: {sorted(missing)}"
        )

    return features[
        FEATURE_COLUMNS
    ].astype(float).copy()
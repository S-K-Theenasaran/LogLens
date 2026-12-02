import re
import ipaddress

import pandas as pd


def extract_ip(message):
    """Extract a valid IPv4 or IPv6 address."""

    candidates = re.findall(
        r"[0-9a-fA-F:.]+",
        str(message)
    )

    for candidate in candidates:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue

    return None


def classify_log(message, level):
    """Identify known security events and system failures."""

    message = str(message).lower()
    level = str(level).upper()

    if any(pattern in message for pattern in [
        "failed login",
        "login failed",
        "authentication failed",
        "failed authentication",
        "invalid credentials",
    ]):
        return "FAILED_LOGIN", "LOW"

    if (
        "unauthorized" in message
        or "access denied" in message
        or re.search(r"\b(?:status=)?(?:401|403)\b", message)
    ):
        return "UNAUTHORIZED_ACCESS", "MEDIUM"

    if any(pattern in message for pattern in [
        "memory limit exceeded",
        "out of memory",
        "memory exhaustion",
    ]):
        return "RESOURCE_FAILURE", "CRITICAL"

    if any(pattern in message for pattern in [
        "service unavailable",
        "server unavailable",
        "database unavailable",
    ]):
        return "SERVICE_FAILURE", "HIGH"

    if any(pattern in message for pattern in [
        "connection timeout",
        "connection refused",
        "database connection failed",
        "query timeout",
        "database error",
    ]):
        return "CONNECTION_FAILURE", "MEDIUM"

    if (
        re.search(r"\b(?:status=)?5\d{2}\b", message)
        or "internal server error" in message
    ):
        return "APPLICATION_FAILURE", "MEDIUM"

    if level in {"CRITICAL", "FATAL"}:
        return "CRITICAL_FAILURE", "HIGH"

    if level == "ERROR":
        return "GENERAL_FAILURE", "LOW"

    return None, None


def detect_security_events(logs):
    """Detect security events and failures from stored logs."""

    columns = [
        "timestamp",
        "component",
        "source_ip",
        "event_type",
        "severity",
        "description",
    ]

    events = []

    for _, row in logs.iterrows():

        event_type, severity = classify_log(
            row["message"],
            row["level"],
        )

        if event_type is None:
            continue

        events.append({
            "timestamp": row["timestamp"],
            "component": row["component"],
            "source_ip": extract_ip(row["message"]),
            "event_type": event_type,
            "severity": severity,
            "description": row["message"],
        })

    return pd.DataFrame(events, columns=columns)


def detect_brute_force(
    security_events,
    threshold=5,
    window_size="60s",
):
    """Detect repeated failed logins from the same IP."""

    columns = [
        "timestamp",
        "source_ip",
        "event_type",
        "failed_attempts",
        "severity",
        "description",
    ]

    failures = security_events[
        (security_events["event_type"] == "FAILED_LOGIN")
        & security_events["source_ip"].notna()
    ].copy()

    if failures.empty:
        return pd.DataFrame(columns=columns)

    failures["timestamp"] = pd.to_datetime(
        failures["timestamp"]
    )

    duration = pd.Timedelta(window_size)

    alerts = []

    for source_ip, group in failures.groupby("source_ip"):

        group = group.sort_values("timestamp")
        timestamps = group["timestamp"].tolist()

        left = 0
        alerted = False

        for right, timestamp in enumerate(timestamps):

            while timestamp - timestamps[left] > duration:
                left += 1

            attempts = right - left + 1

            if attempts < threshold:
                alerted = False

            if attempts >= threshold and not alerted:

                alerts.append({
                    "timestamp": timestamp,
                    "source_ip": source_ip,
                    "event_type": "POTENTIAL_BRUTE_FORCE",
                    "failed_attempts": attempts,
                    "severity": "HIGH",
                    "description": (
                        f"{attempts} failed login attempts "
                        f"from {source_ip} within {window_size}"
                    ),
                })

                alerted = True

    return pd.DataFrame(alerts, columns=columns)
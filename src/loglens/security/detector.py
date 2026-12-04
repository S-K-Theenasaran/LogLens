import re
import ipaddress

import pandas as pd

from loglens.analysis.ip_tracker import extract_ip_addresses


def extract_ip(message):
    """Extract a valid IPv4 or IPv6 address."""

    addresses = extract_ip_addresses(message)

    return addresses[0] if addresses else None


def classify_log(message, level):
    """Identify security threats and system failures."""

    message = str(message).lower()
    level = str(level).strip().upper()

    # ==========================================
    # CRITICAL SECURITY INCIDENTS
    # ==========================================

    if any(pattern in message for pattern in [
        "data exfiltration",
        "unusual outbound data transfer",
    ]):
        return "POTENTIAL_DATA_EXFILTRATION", "CRITICAL"

    if any(pattern in message for pattern in [
        "ddos",
        "abnormally high incoming request volume",
    ]):
        return "POTENTIAL_DDOS", "CRITICAL"

    # ==========================================
    # HIGH-RISK SECURITY INCIDENTS
    # ==========================================

    if any(pattern in message for pattern in [
        "privilege escalation",
        "unauthorized administrator",
    ]):
        return "PRIVILEGE_ESCALATION", "HIGH"

    if "sql injection" in message:
        return "POTENTIAL_SQL_INJECTION", "HIGH"

    if any(pattern in message for pattern in [
        "port scan",
        "connection attempts across multiple ports",
    ]):
        return "POTENTIAL_PORT_SCAN", "HIGH"

    if any(pattern in message for pattern in [
        "credential stuffing",
        "authentication failures across multiple accounts",
    ]):
        return "CREDENTIAL_STUFFING", "HIGH"

    if any(pattern in message for pattern in [
        "malicious upload",
        "unsafe file upload",
    ]):
        return "MALICIOUS_UPLOAD", "HIGH"

    if "suspicious session" in message:
        return "SESSION_ANOMALY", "HIGH"

    # ==========================================
    # AUTHENTICATION EVENTS
    # ==========================================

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
        or re.search(
            r"\b(?:status=)?(?:401|403)\b",
            message
        )
    ):
        return "UNAUTHORIZED_ACCESS", "MEDIUM"

    # ==========================================
    # PAYMENT FAILURES
    # ==========================================

    if any(pattern in message for pattern in [
        "payment processing failed",
        "payment gateway response timeout",
        "payment failed",
        "payment timeout",
        "payment declined",
    ]):
        return "PAYMENT_FAILURE", "HIGH"

    # ==========================================
    # DATABASE FAILURES
    # ==========================================

    if any(pattern in message for pattern in [
        "database connection refused",
        "database unavailable",
    ]):
        return "DATABASE_UNAVAILABLE", "CRITICAL"

    if any(pattern in message for pattern in [
        "lock wait timeout",
        "deadlock detected",
        "sql error 1205",
        "database deadlock",
    ]):
        return "DATABASE_FAILURE", "HIGH"

    # ==========================================
    # SERVER AND RESOURCE FAILURES
    # ==========================================

    if any(pattern in message for pattern in [
        "memory limit exceeded",
        "out of memory",
        "memory exhaustion",
        "disk storage space exhausted",
    ]):
        return "RESOURCE_FAILURE", "CRITICAL"

    if any(pattern in message for pattern in [
        "application terminated unexpectedly",
        "application crash",
        "server crash",
    ]):
        return "APPLICATION_CRASH", "CRITICAL"

    # ==========================================
    # SERVICE FAILURES
    # ==========================================

    if any(pattern in message for pattern in [
        "service unavailable",
        "server unavailable",
    ]):
        return "SERVICE_FAILURE", "HIGH"

    # ==========================================
    # CONNECTION FAILURES
    # ==========================================

    if any(pattern in message for pattern in [
        "connection timeout",
        "connection refused",
        "database connection failed",
        "query timeout",
        "database error",
        "dns resolution failed",
    ]):
        return "CONNECTION_FAILURE", "HIGH"

    # ==========================================
    # BUSINESS OPERATION FAILURES
    # ==========================================

    if any(pattern in message for pattern in [
        "unable to process customer order",
        "email delivery failed",
        "sms provider unavailable",
        "unable to save uploaded file",
        "unexpected error occurred in scheduled task",
    ]):
        return "BUSINESS_OPERATION_FAILURE", "HIGH"

    # ==========================================
    # APPLICATION FAILURES
    # ==========================================

    if (
        re.search(
            r"\b(?:status=)?5\d{2}\b",
            message
        )
        or "internal server error" in message
    ):
        return "APPLICATION_FAILURE", "HIGH"

    # ==========================================
    # GENERAL SEVERITY FALLBACK
    # ==========================================

    if level in {"CRITICAL", "FATAL"}:
        return "CRITICAL_FAILURE", "CRITICAL"

    if level == "ERROR":
        return "GENERAL_FAILURE", "MEDIUM"

    return None, None


def detect_security_events(logs):
    """Detect security incidents and preserve technical evidence."""

    columns = [
        "timestamp",
        "component",
        "source_ip",
        "event_type",
        "severity",
        "description",
        "log_id",
        "error_fingerprint",
    ]

    events = []

    for _, row in logs.iterrows():

        event_type, severity = classify_log(
            row["message"],
            row["level"],
        )

        if event_type is None:
            continue

        log_id = row.get("id")

        error_fingerprint = row.get(
            "error_fingerprint"
        )

        log_id = (
            None if pd.isna(log_id)
            else int(log_id)
        )

        error_fingerprint = (
            None if pd.isna(error_fingerprint)
            else str(error_fingerprint)
        )

        events.append({
            "timestamp": row["timestamp"],

            "component": row["component"],

            "source_ip": extract_ip(
                row["message"]
            ),

            "event_type": event_type,

            "severity": severity,

            "description": row["message"],

            "log_id": log_id,

            "error_fingerprint": error_fingerprint,
        })

    result = pd.DataFrame(
        events,
        columns=columns
    )

    result["log_id"] = pd.array(
        result["log_id"],
        dtype="Int64"
    )

    return result
def detect_brute_force(
    security_events,
    threshold=5,
    window_size="60s",
):
    """Detect repeated failed logins per IP and service."""

    columns = [
        "timestamp",
        "component",
        "source_ip",
        "event_type",
        "failed_attempts",
        "severity",
        "description",
    ]

    if security_events.empty:
        return pd.DataFrame(columns=columns)

    failures = security_events[
        (security_events["event_type"] == "FAILED_LOGIN")
        & security_events["source_ip"].notna()
    ].copy()

    if failures.empty:
        return pd.DataFrame(columns=columns)

    failures["timestamp"] = pd.to_datetime(
        failures["timestamp"],
        errors="coerce",
        utc=True,
    )

    failures = failures.dropna(
        subset=["timestamp"]
    )

    duration = pd.Timedelta(window_size)

    alerts = []

    for (component, source_ip), group in failures.groupby(
        ["component", "source_ip"]
    ):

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
                    "component": component,
                    "source_ip": source_ip,
                    "event_type": "POTENTIAL_BRUTE_FORCE",
                    "failed_attempts": attempts,
                    "severity": "HIGH",
                    "description": (
                        f"{attempts} failed login attempts "
                        f"from {source_ip} within "
                        f"{window_size}"
                    ),
                })

                alerted = True

    return pd.DataFrame(
        alerts,
        columns=columns
    )
import sqlite3
import ipaddress

import pandas as pd

from loglens.storage.database import DB_PATH

from loglens.analysis.ip_tracker import (
    extract_ip_addresses,
    SUSPICIOUS_PATTERNS,
)


SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def initialize_ip_watchlist():

    with sqlite3.connect(DB_PATH) as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS suspicious_ips (
                ip_address TEXT PRIMARY KEY,
                ip_version INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                event_count INTEGER NOT NULL DEFAULT 0,
                highest_severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'SUSPICIOUS'
            )
        """)

        connection.execute("""
            CREATE TABLE IF NOT EXISTS suspicious_ip_events (
                log_id INTEGER NOT NULL,
                ip_address TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                component TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,

                PRIMARY KEY (
                    log_id,
                    ip_address
                )
            )
        """)

    print("IP watchlist initialized successfully.")


def classify_ip_risk(message, level):

    message = message.lower()
    level = str(level).upper()

    if any(pattern in message for pattern in (
        "ddos",
        "data exfiltration"
    )):
        return "CRITICAL"

    if any(pattern in message for pattern in (
        "sql injection",
        "privilege escalation",
        "brute force",
        "brute-force",
        "credential stuffing",
        "port scan",
        "malicious"
    )):
        return "HIGH"

    if level == "CRITICAL":
        return "CRITICAL"

    if any(pattern in message for pattern in (
        "unauthorized",
        "access denied"
    )):
        return "MEDIUM"

    return "LOW"


def update_ip_watchlist(logs):

    inserted = 0

    if logs.empty:
        return inserted

    with sqlite3.connect(DB_PATH) as connection:

        for _, row in logs.iterrows():

            message = str(row["message"])

            matched_patterns = [
                pattern
                for pattern in SUSPICIOUS_PATTERNS
                if pattern in message.lower()
            ]

            if not matched_patterns:
                continue

            addresses = extract_ip_addresses(message)

            if not addresses:
                continue

            timestamp = pd.Timestamp(
                row["timestamp"]
            ).strftime("%Y-%m-%d %H:%M:%S")

            component = str(row["component"])

            event_type = matched_patterns[0].upper().replace(
                " ", "_"
            ).replace("-", "_")

            severity = classify_ip_risk(
                message,
                row["level"]
            )

            for address in addresses:

                cursor = connection.execute("""
                    INSERT OR IGNORE INTO suspicious_ip_events (
                        log_id,
                        ip_address,
                        timestamp,
                        component,
                        event_type,
                        severity
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                """, (
                    int(row["id"]),
                    address,
                    timestamp,
                    component,
                    event_type,
                    severity
                ))

                if cursor.rowcount == 0:
                    continue

                existing = connection.execute("""
                    SELECT highest_severity
                    FROM suspicious_ips
                    WHERE ip_address = ?
                """, (address,)).fetchone()

                highest_severity = severity

                if existing:

                    old_severity = existing[0]

                    if SEVERITY_RANK.get(
                        old_severity, 0
                    ) > SEVERITY_RANK.get(
                        severity, 0
                    ):
                        highest_severity = old_severity

                connection.execute("""
                    INSERT INTO suspicious_ips (
                        ip_address,
                        ip_version,
                        first_seen,
                        last_seen,
                        event_count,
                        highest_severity,
                        status
                    )
                    VALUES (?, ?, ?, ?, 1, ?, 'SUSPICIOUS')

                    ON CONFLICT(ip_address) DO UPDATE SET

                        first_seen = MIN(
                            suspicious_ips.first_seen,
                            excluded.first_seen
                        ),

                        last_seen = MAX(
                            suspicious_ips.last_seen,
                            excluded.last_seen
                        ),

                        event_count =
                            suspicious_ips.event_count + 1,

                        highest_severity =
                            excluded.highest_severity,

                        status = CASE
                            WHEN suspicious_ips.status = 'CLEARED'
                            THEN 'SUSPICIOUS'
                            ELSE suspicious_ips.status
                        END

                """, (
                    address,
                    ipaddress.ip_address(address).version,
                    timestamp,
                    timestamp,
                    highest_severity
                ))

                inserted += 1

    return inserted


def load_ip_watchlist():

    with sqlite3.connect(DB_PATH) as connection:

        return pd.read_sql_query("""
            SELECT
                s.*,

                (
                    SELECT GROUP_CONCAT(DISTINCT e.component)
                    FROM suspicious_ip_events e
                    WHERE e.ip_address = s.ip_address
                ) AS affected_services,

                (
                    SELECT GROUP_CONCAT(DISTINCT e.event_type)
                    FROM suspicious_ip_events e
                    WHERE e.ip_address = s.ip_address
                ) AS threat_types

            FROM suspicious_ips s

            ORDER BY
                CASE highest_severity
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    WHEN 'LOW' THEN 1
                    ELSE 0
                END DESC,

                last_seen DESC

        """, connection)
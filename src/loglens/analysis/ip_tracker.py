import ipaddress
import re
from collections import Counter


SUSPICIOUS_PATTERNS = (
    "unauthorized",
    "failed login",
    "invalid credentials",
    "brute force",
    "brute-force",
    "sql injection",
    "privilege escalation",
    "credential stuffing",
    "port scan",
    "ddos",
    "malicious",
    "data exfiltration",
    "access denied",
)


def extract_ip_addresses(message):

    candidates = re.findall(
        r"[0-9a-fA-F:.]+",
        str(message)
    )

    valid_ips = set()

    for candidate in candidates:

        candidate = candidate.strip(".")

        if "." not in candidate and ":" not in candidate:
            continue

        try:
            address = ipaddress.ip_address(candidate)
            valid_ips.add(str(address))

        except ValueError:
            continue

    return sorted(valid_ips)


def track_suspicious_ips(evidence):

    counts = Counter()

    for item in evidence:

        message = str(item.get("message", ""))

        suspicious = any(
            pattern in message.lower()
            for pattern in SUSPICIOUS_PATTERNS
        )

        if not suspicious:
            continue

        addresses = extract_ip_addresses(message)

        for address in addresses:
            counts[address] += 1

    return [
        {
            "ip_address": address,
            "ip_version": ipaddress.ip_address(address).version,
            "attempts": count,
            "status": "SUSPICIOUS"
        }
        for address, count in counts.most_common()
    ]
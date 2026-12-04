import hashlib
import json
import re

import pandas as pd


def normalize_value(value):
    """Normalize missing and optional values."""

    if value is None or pd.isna(value):
        return ""

    return str(value).strip()


def normalize_error_message(message):
    """Remove volatile identifiers while preserving error details."""

    message = normalize_value(message)

    # Normalize UUIDs.
    message = re.sub(
        r"\b[0-9a-fA-F]{8}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{12}\b",
        "<UUID>",
        message
    )

    # Normalize timestamps.
    message = re.sub(
        r"\b\d{4}-\d{2}-\d{2}[ T]"
        r"\d{2}:\d{2}:\d{2}"
        r"(?:\.\d+)?(?:Z)?",
        "<TIMESTAMP>",
        message
    )

    # Normalize Python-style memory addresses.
    message = re.sub(
        r"(?i)(at\s+)0x[0-9a-f]+",
        r"\1<ADDRESS>",
        message
    )

    # Normalize whitespace.
    message = re.sub(
        r"\s+",
        " ",
        message
    )

    return message.strip()


def build_error_signature(log):
    """Build a stable identity for a specific error."""

    return {
        "version": 1,

        "component": normalize_value(
            log.get("component")
        ),

        "exception_type": normalize_value(
            log.get("exception_type")
        ),

        "error_code": normalize_value(
            log.get("error_code")
        ),

        "programming_language": normalize_value(
            log.get("programming_language")
        ),

        "source_file": normalize_value(
            log.get("source_file")
        ).replace("\\", "/"),

        "message": normalize_error_message(
            log.get("message")
        )
    }


def generate_error_fingerprint(log):
    """Generate a deterministic SHA-256 error fingerprint."""

    signature = build_error_signature(log)

    serialized = json.dumps(
        signature,
        sort_keys=True,
        ensure_ascii=False
    )

    return hashlib.sha256(
        serialized.encode("utf-8")
    ).hexdigest()
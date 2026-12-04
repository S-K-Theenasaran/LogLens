import re

from loglens.analysis.ip_tracker import extract_ip_addresses


REDACTED_IP = "[REDACTED_IP]"
REDACTED_EMAIL = "[REDACTED_EMAIL]"
REDACTED_SECRET = "[REDACTED_SECRET]"
REDACTED_TOKEN = "[REDACTED_TOKEN]"
REDACTED_CREDENTIALS = "[REDACTED_CREDENTIALS]"
REDACTED_PRIVATE_KEY = "[REDACTED_PRIVATE_KEY]"


# ==========================================
# SENSITIVE INFORMATION PATTERNS
# ==========================================

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+"
    r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

SECRET_PATTERN = re.compile(
    r"(?i)"
    r"(\b(?:password|passwd|pwd|"
    r"api[_-]?key|secret[_-]?key|"
    r"client[_-]?secret|access[_-]?token|"
    r"refresh[_-]?token|db[_-]?password)"
    r"[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|"
    r"[^\s,;&}\]]+)"
)

BEARER_PATTERN = re.compile(
    r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"
)

JWT_PATTERN = re.compile(
    r"\beyJ[A-Za-z0-9_-]+\."
    r"[A-Za-z0-9_-]+\."
    r"[A-Za-z0-9_-]+\b"
)

DATABASE_CREDENTIAL_PATTERN = re.compile(
    r"(?i)"
    r"(\b[a-z][a-z0-9+.-]*://)"
    r"([^/\s@]+)@"
)

PRIVATE_KEY_PATTERN = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r".*?"
    r"-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL
)

API_TOKEN_PATTERN = re.compile(
    r"\b(?:gsk_|sk-|ghp_|github_pat_|"
    r"xoxb-|xoxp-)"
    r"[A-Za-z0-9_-]{8,}"
)

IPV4_PATTERN = re.compile(
    r"(?<![\d.])"
    r"(?:\d{1,3}\.){3}\d{1,3}"
    r"(?![\d.])"
)


# ==========================================
# SANITIZE TEXT
# ==========================================

def sanitize_text(value):

    if value is None:
        return None

    # Initialize text before performing replacements.

    text = str(value)

    # Remove private keys.

    text = PRIVATE_KEY_PATTERN.sub(
        REDACTED_PRIVATE_KEY,
        text
    )

    # Remove credentials embedded in URLs.

    text = DATABASE_CREDENTIAL_PATTERN.sub(
        lambda match: (
            match.group(1)
            + REDACTED_CREDENTIALS
            + "@"
        ),
        text
    )

    # Remove bearer tokens.

    text = BEARER_PATTERN.sub(
        f"Bearer {REDACTED_TOKEN}",
        text
    )

    # Remove JWT tokens.

    text = JWT_PATTERN.sub(
        REDACTED_TOKEN,
        text
    )

    # Remove named secrets.

    text = SECRET_PATTERN.sub(
        lambda match: (
            match.group(1)
            + REDACTED_SECRET
        ),
        text
    )

    # Remove recognizable API tokens.

    text = API_TOKEN_PATTERN.sub(
        REDACTED_TOKEN,
        text
    )

    # Remove email addresses.

    text = EMAIL_PATTERN.sub(
        REDACTED_EMAIL,
        text
    )

    # Remove recognized IPv6 and IPv4 addresses.

    addresses = extract_ip_addresses(text)

    for address in sorted(
        set(addresses),
        key=len,
        reverse=True
    ):

        text = text.replace(
            address,
            REDACTED_IP
        )

    # Remove remaining IPv4 addresses,
    # including those followed by port numbers.

    text = IPV4_PATTERN.sub(
        REDACTED_IP,
        text
    )

    return text


# ==========================================
# RECURSIVE SANITIZATION
# ==========================================

def sanitize_value(value):

    if isinstance(value, str):
        return sanitize_text(value)

    if isinstance(value, dict):

        return {
            key: sanitize_value(item)
            for key, item in value.items()
        }

    if isinstance(value, list):

        return [
            sanitize_value(item)
            for item in value
        ]

    if isinstance(value, tuple):

        return tuple(
            sanitize_value(item)
            for item in value
        )

    return value
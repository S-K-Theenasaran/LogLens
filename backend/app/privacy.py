import re
import ipaddress


def sanitize_text(value, *, redact_network_addresses=True):

    text = str(value or "")

    # Private keys, including incomplete PEM blocks.
    text = re.sub(
        r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
        "[REDACTED_PRIVATE_KEY]", text
    )

    # Credentials inside connection URLs.
    text = re.sub(
        r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@]+@",
        r"\1[REDACTED_CREDENTIALS]@", text
    )


    # Basic authentication credentials.
    text = re.sub(
        r"(?i)\bBasic\s+[A-Za-z0-9+/=]{8,}",
        "Basic [REDACTED]", text
    )

    # HTTP session cookies.
    text = re.sub(
        r"""(?im)(?<![\w-])(["']?(?:set-cookie|cookie)["']?\s*:\s*)(?:"[^"]*"|'[^']*'|[^\r\n]+)""",
        r"\1[REDACTED]", text
    )

    # Standalone provider API keys.
    text = re.sub(
        r"(?<![\w-])(?:ll_ing_[A-Za-z0-9_-]{16,}|gsk_[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})(?![\w-])",
        "[REDACTED_TOKEN]", text
    )

    # JSON-formatted credentials.
    text = re.sub(
        r"""(?i)(["'](?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|authorization|session[_-]?id)["']\s*:\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')""",
        r"\1[REDACTED]", text
    )

    # Labelled personal information.
    text = re.sub(
        r"""(?i)(?<![\w-])(["']?(?:phone|mobile|telephone|nic|national[_ -]?id|passport|ssn|card[_ -]?number|cvv|full[_ -]?name|first[_ -]?name|last[_ -]?name)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^,;\r\n}\]]+)""",
        r"\1[REDACTED_PERSONAL_DATA]", text
    )

    # International phone numbers.
    text = re.sub(
        r"(?<!\w)\+\d(?:[ -]?\d){7,14}(?!\d)",
        "[REDACTED_PHONE]", text
    )


    # Email addresses.
    text = re.sub(
        r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b",
        "[REDACTED_EMAIL]",
        text
    )

    if redact_network_addresses:
        # IPv4 addresses.
        text = re.sub(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            "[REDACTED_IP]",
            text
        )

        # IPv6 addresses.
        def mask_ipv6(match):

            candidate = match.group(0)

            try:

                address = ipaddress.ip_address(candidate)

                if address.version == 6:
                    return "[REDACTED_IP]"

            except ValueError:
                pass

            return candidate

        text = re.sub(
            r"(?<![\w:])[0-9a-fA-F:]{3,}(?![\w:])",
            mask_ipv6,
            text
        )

    # Bearer tokens.
    text = re.sub(
        r"(?i)Bearer\s+\S+",
        "Bearer [REDACTED]",
        text
    )

    # JWT tokens.
    text = re.sub(
        r"\beyJ[\w-]+\.[\w-]+\.[\w-]+\b",
        "[REDACTED_TOKEN]",
        text
    )

    # Common credentials.
    text = re.sub(
        r"""(?i)\b(password|passwd|token|secret|api[_-]?key|authorization)\b\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\s,;]+)""",
        r"\1=[REDACTED]",
        text
    )

    return text

const nlp = require("compromise");

function sanitizeLog(logMessage) {
    if (typeof logMessage !== "string") {
        throw new TypeError("Invalid log message");
    }

    let sanitized = logMessage;

    // Redact authorization credentials.
    sanitized = sanitized.replace(
        /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+/gi,
        "$1 [REDACTED_TOKEN]"
    );

    // Redact sensitive fields.
    sanitized = sanitized.replace(
        /\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|token|session[_-]?id|authorization|cookie|username|user[_-]?id|full[_-]?name|name|nic|address|phone|email)["']?\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^,\s;}\]]+)/gi,
        "$1=[REDACTED]"
    );

    // Redact email addresses.
    sanitized = sanitized.replace(
        /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
        "[REDACTED_EMAIL]"
    );

    // Redact JWT tokens.
    sanitized = sanitized.replace(
        /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
        "[REDACTED_TOKEN]"
    );

    // Redact Sri Lankan NIC numbers.
    sanitized = sanitized.replace(
        /\b(?:\d{9}[vVxX]|\d{12})\b/g,
        "[REDACTED_NIC]"
    );

    // Redact phone numbers.
    sanitized = sanitized.replace(
        /(?<![\w\d])(?:\+94|0094|0)7\d(?:[ -]?\d){7}(?!\d)/g,
        "[REDACTED_PHONE]"
    );

    // Redact possible payment card numbers.
    sanitized = sanitized.replace(
        /\b(?:\d[ -]?){12,18}\d\b/g,
        "[REDACTED_CARD]"
    );

    // Detect personal names locally.
    const names = nlp(sanitized)
        .people()
        .out("array");

    for (const name of names) {
        if (name.trim()) {
            sanitized = // Redact names following common identity labels.
sanitized = sanitized.replace(
    /\b([Cc]ustomer|[Uu]ser|[Ee]mployee|[Pp]atient|[Cc]lient|[Mm]ember|[Aa]pplicant|[Ss]tudent)\s+([\p{Lu}][\p{L}'’-]*(?:\s+[\p{Lu}][\p{L}'’-]*)*)/gu,
    "$1 [REDACTED_NAME]"
);
        }
    }

    return sanitized;
}

module.exports = { sanitizeLog };
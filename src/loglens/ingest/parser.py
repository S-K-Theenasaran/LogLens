import re
from datetime import datetime

import pandas as pd


# ==========================================
# LOG HEADER PATTERN
# ==========================================

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} "
    r"\d{2}:\d{2}:\d{2})\s+"
    r"(?P<level>INFO|WARNING|WARN|ERROR|DEBUG|CRITICAL|FATAL)\s+"
    r"(?P<component>\S+)\s+"
    r"(?P<message>.*)$",
    re.DOTALL
)


# ==========================================
# TECHNICAL ERROR PATTERNS
# ==========================================

EXCEPTION_PATTERN = re.compile(
    r"\b((?:[\w$]+\.)*"
    r"[A-Za-z_][\w$]*(?:Error|Exception|Fault))\b"
)

ERROR_CODE_PATTERN = re.compile(
    r"\b("
    r"SQLSTATE\s*\[?[A-Z0-9]{5}\]?"
    r"|ORA-\d{5}"
    r"|ER_[A-Z0-9_]+"
    r"|ECONNREFUSED"
    r"|ECONNRESET"
    r"|ECONNABORTED"
    r"|ETIMEDOUT"
    r"|ENOENT"
    r"|EACCES"
    r"|EPERM"
    r"|EADDRINUSE"
    r"|EADDRNOTAVAIL"
    r"|ENOTFOUND"
    r"|EPIPE"
    r"|ENOSPC"
    r"|ENOMEM"
    r"|EIO"
    r"|EMFILE"
    r"|ENFILE"
    r"|EHOSTUNREACH"
    r"|ENETUNREACH"
    r"|EAGAIN"
    r"|EEXIST"
    r"|EINVAL"
    r"|EROFS"
    r"|EISDIR"
    r"|ENOTDIR"
    r"|ERR_[A-Z0-9_]+"
    r"|0x[0-9A-Fa-f]+"
    r")\b"
)

PYTHON_LOCATION_PATTERN = re.compile(
    r'File "([^"]+)", line (\d+)'
)

SOURCE_LOCATION_PATTERN = re.compile(
    r"([^\s()]+\.(?:js|jsx|ts|tsx|py|java|cs|php|go|rb))"
    r":(\d+)(?::(\d+))?"
)

STACK_TRACE_PATTERN = re.compile(
    r"^\s*(?:"
    r"Traceback \(most recent call last\):"
    r"|File \".+\", line \d+"
    r"|at\s+"
    r"|Caused by:"
    r"|Suppressed:"
    r"|During handling of the above exception"
    r"|The above exception was the direct cause"
    r"|\.\.\. \d+ more"
    r"|\^+"
    r")"
)


# ==========================================
# IDENTIFY PROGRAMMING LANGUAGE
# ==========================================

def identify_language(message, source_file=None):

    text = message.lower()

    if source_file:

        extension = source_file.lower().rsplit(".", 1)[-1]

        languages = {
            "py": "Python",
            "js": "JavaScript",
            "jsx": "JavaScript",
            "ts": "TypeScript",
            "tsx": "TypeScript",
            "java": "Java",
            "cs": "C#",
            "php": "PHP",
            "go": "Go",
            "rb": "Ruby"
        }

        if extension in languages:
            return languages[extension]

    if (
        "traceback (most recent call last)" in text
        or "modulenotfounderror" in text
        or "indentationerror" in text
    ):
        return "Python"

    if (
        "node:internal" in text
        or "cannot read properties of undefined" in text
        or "node_modules" in text
    ):
        return "JavaScript"

    if (
        "java.lang." in text
        or "java.sql." in text
    ):
        return "Java"

    if (
        "system.nullreferenceexception" in text
        or "system.invalidoperationexception" in text
    ):
        return "C# / .NET"

    return "Unknown"


# ==========================================
# EXTRACT SPECIFIC ERROR DETAILS
# ==========================================

def extract_error_details(message):

    message = str(message)

    exceptions = list(dict.fromkeys(
        EXCEPTION_PATTERN.findall(message)
    ))

    error_codes = list(dict.fromkeys(
        ERROR_CODE_PATTERN.findall(message)
    ))

    source_file = None
    source_line = None
    source_column = None

    # Python traceback locations.

    python_locations = (
        PYTHON_LOCATION_PATTERN.findall(message)
    )

    if python_locations:

        source_file, line = python_locations[-1]

        source_line = int(line)

    else:

        # JavaScript, TypeScript and other
        # source-code locations.

        locations = SOURCE_LOCATION_PATTERN.findall(
            message
        )

        if locations:

            source_file, line, column = locations[0]

            source_line = int(line)

            if column:
                source_column = int(column)

    stack_trace = "\n".join(
        line
        for line in message.splitlines()
        if STACK_TRACE_PATTERN.match(line)
    )

    return {
        "exception_type": (
            exceptions[-1] if exceptions else None
        ),

        "exception_types": exceptions,

        "error_code": (
            error_codes[0] if error_codes else None
        ),

        "error_codes": error_codes,

        "source_file": source_file,

        "source_line": source_line,

        "source_column": source_column,

        "programming_language": identify_language(
            message,
            source_file
        ),

        "stack_trace": stack_trace or None,

        "has_stack_trace": bool(stack_trace)
    }


# ==========================================
# PARSE ONE LOG ENTRY
# ==========================================

def parse_log_line(line):
    """Parse a server log entry and extract technical details."""

    match = LOG_PATTERN.match(line.strip())

    if not match:
        return None

    result = match.groupdict()

    try:

        result["timestamp"] = datetime.strptime(
            result["timestamp"],
            "%Y-%m-%d %H:%M:%S"
        )

    except ValueError:

        return None

    result.update(
        extract_error_details(
            result["message"]
        )
    )

    return result


# ==========================================
# RECOGNIZE MULTILINE CONTINUATIONS
# ==========================================

def is_error_continuation(line):

    if STACK_TRACE_PATTERN.match(line):
        return True

    if EXCEPTION_PATTERN.search(line):
        return True

    if line.startswith((" ", "\t")):
        return True

    return False


# ==========================================
# PARSE COMPLETE LOG FILE
# ==========================================

def parse_log_file(file_path):
    """Parse logs while preserving multiline error context."""

    parsed_logs = []

    failed_logs = []

    current_lines = []

    current_line_number = None

    def flush_current_log():

        nonlocal current_lines
        nonlocal current_line_number

        if not current_lines:
            return

        raw_log = "\n".join(current_lines)

        parsed = parse_log_line(raw_log)

        if parsed is not None:

            parsed["line_number"] = current_line_number

            parsed["raw_log"] = raw_log

            parsed_logs.append(parsed)

        else:

            failed_logs.append({
                "line_number": current_line_number,
                "raw_line": raw_log
            })

        current_lines = []

        current_line_number = None

    with open(
        file_path,
        "r",
        encoding="utf-8",
        errors="replace"
    ) as file:

        for line_number, line in enumerate(
            file,
            start=1
        ):

            clean_line = line.rstrip("\r\n")

            # A new timestamped log starts.

            if LOG_PATTERN.match(clean_line):

                flush_current_log()

                current_lines = [clean_line]

                current_line_number = line_number

            # Append stack trace or exception details.

            elif current_lines and is_error_continuation(
                clean_line
            ):

                current_lines.append(clean_line)

            elif not clean_line.strip():

                if current_lines:
                    current_lines.append(clean_line)

            else:

                flush_current_log()

                failed_logs.append({
                    "line_number": line_number,
                    "raw_line": clean_line
                })

    # Store the final buffered log.

    flush_current_log()

    return (
        pd.DataFrame(parsed_logs),
        pd.DataFrame(failed_logs)
    )
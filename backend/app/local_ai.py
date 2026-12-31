import re

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline


ML_THRESHOLD = 0.75


NORMAL_EXAMPLES = [
    "User login successful",
    "Server health check passed",
    "Request completed successfully",
    "Database query executed successfully",
    "Payment processed successfully",
    "Token refreshed successfully",
    "Scheduler task completed",
    "User logged out",
    "Connection established successfully",
    "Service started normally",
    "Cache updated successfully",
    "GET dashboard returned 200",
    "Backup completed successfully",
    "Network connection restored",
    "No errors detected",
    "Database transaction committed",

    # Normal backend activity.
    "Backend heartbeat",
    "Database Backend heartbeat",
    "Order Backend heartbeat",
    "Storage Backend heartbeat",
    "Scheduler Backend heartbeat",
    "Network Backend heartbeat",
    "Authentication Backend heartbeat",
    "Payment Backend heartbeat",
    "Heartbeat received successfully",
    "Database connection healthy",
    "Storage write completed successfully",
    "Network connection healthy",
    "Server running normally",
    "Order processed successfully",
    "Application started successfully",
    "File uploaded successfully",
    "Request received",
    "Connection pool initialized",
    "System operational",
    "Service available",
    "Background task completed",
    "Health check successful",
    "All systems operational",
    "Database connection established",
    "Storage available",
    "Scheduled job completed",
]


ERROR_EXAMPLES = [
    "Database connection failed",
    "Lock wait timeout exceeded",
    "SQL Error 1205",
    "Failed login attempt",
    "Potential SQL injection detected",
    "Brute force attack detected",
    "Payment gateway timeout",
    "Server crashed unexpectedly",
    "Network connection refused",
    "Disk space exhausted",
    "Unauthorized access detected",
    "Out of memory exception",
    "Unhandled application exception",
    "Connection pool exhausted",
    "Request failed with status 500",
    "Storage write failure",
    "Background task failed",
    "Service unavailable",
    "Connection reset by peer",
    "Authentication token invalid",

    # Additional failure examples.
    "Backend heartbeat failed",
    "Heartbeat timeout",
    "Heartbeat not received",
    "Database connection lost",
    "Database unavailable",
    "Storage service unavailable",
    "Storage device disconnected",
    "Payment transaction failed",
    "Application process terminated unexpectedly",
    "Network request timed out",
    "Scheduler execution failed",
    "Service crashed unexpectedly",
    "Critical system failure",
    "Request processing exception",
    "Unable to connect to server",
    "File upload failed",
    "Disk write error",
    "Database transaction failed",
    "Connection pool timeout",
    "Internal server error",
]


ERROR_PATTERNS = [

    (
        r"\bopen\s+app://dd/error-dialog\b"
        r"[^\r\n]*\bsource:\s*error-dialog-from-backend\b",
        "Medium",
        "Backend Error Dialog Opened"
    ),

    # HTTP proxy request failures
    (
        r"\bHTTP\s+(?:CONNECT|GET|POST|PUT|PATCH|"
        r"DELETE|HEAD|OPTIONS)\b"
        r"[^\r\n]*:\s*failed after\s+\S+"
        r"\s+with\s+0\s+bytes transferred\b",
        "Medium",
        "Network Connection Failure"
    ),

    (
        r"\b(?:application|service)(?:\s+process)?\s+"
        r"(?:crashed|terminated unexpectedly)\b|"
        r"\b(?:application|service)\s+crash\s+detected\b",
        "Critical",
        "Application Crash"
    ),

    (
        r"server crash",
        "Critical",
        "Server Crash"
    ),
    (
        r"out of memory",
        "Critical",
        "Memory Exhaustion"
    ),
    (
        r"disk space exhausted|disk full",
        "Critical",
        "Disk Space Exhaustion"
    ),
    (
        r"database unavailable",
        "Critical",
        "Database Unavailable"
    ),
    (
        r"sql injection",
        "High",
        "Potential SQL Injection"
    ),
    (
        r"brute.force|repeated failed login",
        "High",
        "Potential Brute Force Attack"
    ),
    (
        r"unauthorized access|security breach",
        "High",
        "Security Incident"
    ),
    (
        r"sql(?:state)?[\s\S]*1205|lock wait timeout",
        "High",
        "Database Lock Wait Timeout"
    ),
    (
        r"connection pool exhausted|connection pool timeout",
        "High",
        "Database Connection Pool Exhaustion"
    ),
    (
        r"database.*(?:timeout|connection failed|"
        r"connection refused|connection lost)",
        "High",
        "Database Connection Failure"
    ),
    (
        r"heartbeat.*(?:failed|failure|timeout|"
        r"timed out|not received|missing|lost)",
        "High",
        "Backend Heartbeat Failure"
    ),
    (
        r"payment.*(?:failed|failure|timeout)",
        "High",
        "Payment Processing Failure"
    ),
    (
        r"storage.*(?:failed|failure|unavailable|disconnected)",
        "High",
        "Storage Failure"
    ),
    (
        r"network.*(?:failure|timeout|timed out|refused)",
        "High",
        "Network Connection Failure"
    ),
    (
        r"failed login|invalid credentials",
        "Medium",
        "Authentication Failure"
    ),
    (
        r"unhandled.*exception|internal server error",
        "High",
        "Application Exception"
    ),
    (
        r"service unavailable",
        "High",
        "Service Unavailable"
    ),
    (
        r"connection reset by peer",
        "Medium",
        "Connection Interrupted"
    ),
    (
        r"background task failed|cache refresh failed",
        "Low",
        "Background Operation Failure"
    ),
]


NORMAL_HEARTBEAT_PATTERN = re.compile(
    r"(?:\d{4}-\d{2}-\d{2}[ T]"
    r"\d{2}:\d{2}:\d{2}\s+)?"
    r"(?:\[?INFO\]?\s+)?"
    r"(?:(?:\[[^\]]+\]|[\w.-]+)\s+)?"
    r"Backend heartbeat[.!]?",
    re.IGNORECASE
)


def normalize_message(message, application=None):

    text = str(message).strip()

    # Remove the timestamp.
    text = re.sub(
        r"^\d{4}-\d{2}-\d{2}[ T]"
        r"\d{2}:\d{2}:\d{2}\s+",
        "",
        text
    )

    # Remove the log severity prefix.
    text = re.sub(
        r"^\[?(?:INFO|DEBUG|WARNING|WARN|"
        r"ERROR|CRITICAL|FATAL)\]?\s+",
        "",
        text,
        flags=re.IGNORECASE
    )

    # Remove the component prefix when identified.
    if application and application != "Unknown application":

        component = re.escape(str(application))

        text = re.sub(
            rf"^(?:\[{component}\]|{component})\s+",
            "",
            text,
            flags=re.IGNORECASE
        )

    return text.strip()


def detection_result(
    is_error,
    severity=None,
    title=None,
    method="local_ml"
):

    return {
        "isError": is_error,
        "severity": severity,
        "title": title,
        "detectionMethod": method
    }


from app.sample_learning import match_reference


class LocalErrorDetector:

    def __init__(self):

        self.model = Pipeline([
            (
                "vectorizer",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    lowercase=True
                )
            ),
            (
                "classifier",
                LogisticRegression(
                    max_iter=1000,
                    random_state=42,
                    class_weight="balanced"
                )
            )
        ])

        texts = NORMAL_EXAMPLES + ERROR_EXAMPLES

        labels = (
            [0] * len(NORMAL_EXAMPLES)
            + [1] * len(ERROR_EXAMPLES)
        )

        self.model.fit(texts, labels)

        self.patterns = [
            (
                re.compile(pattern, re.IGNORECASE),
                severity,
                title
            )
            for pattern, severity, title in ERROR_PATTERNS
        ]


    def classify(self, log):

        message = str(log.get("message", ""))

        level = str(
            log.get("level", "")
        ).upper()

        application = log.get("application")

        clean_message = normalize_message(
            message,
            application
        )

        # ==========================================
        # STEP 1: RECOGNIZE NORMAL HEARTBEATS
        # ==========================================

        if level == "INFO":

            if NORMAL_HEARTBEAT_PATTERN.fullmatch(
                message.strip()
            ):

                return detection_result(
                    False,
                    method="health_check"
                )

        # ==========================================
        # STEP 2: IDENTIFY KNOWN ERROR TYPES
        # ==========================================

        for pattern, severity, title in self.patterns:

            if pattern.search(clean_message):

                if level in {"CRITICAL", "FATAL"}:

                    severity = "Critical"

                return detection_result(
                    True,
                    severity,
                    title,
                    "pattern"
                )

        # ==========================================
        # STEP 3: EXPLICIT CRITICAL ERRORS
        # ==========================================

        if level in {"CRITICAL", "FATAL"}:

            return detection_result(
                True,
                "Critical",
                clean_message[:120] or "Critical Error",
                "log_level"
            )

        # ==========================================
        # STEP 4: EXPLICIT APPLICATION ERRORS
        # ==========================================

        learned = match_reference(
            application,
            clean_message,
            log.get("ownerId"),
        )
        if learned is not None:

            return detection_result(
                True,
                learned["severity"],
                learned["title"],
                "learned_reference"
            )

        if level == "ERROR":

            return detection_result(
                True,
                "Medium",
                clean_message[:120] or "Application Error",
                "log_level"
            )

        # ==========================================
        # STEP 5: LOCAL MACHINE LEARNING
        # ==========================================

        probabilities = self.model.predict_proba(
            [clean_message]
        )[0]

        error_probability = float(
            probabilities[1]
        )

        if error_probability >= ML_THRESHOLD:

            return detection_result(
                True,
                "Medium",
                clean_message[:120],
                "local_ml"
            )

        # ==========================================
        # STEP 6: NORMAL ACTIVITY
        # ==========================================

        return detection_result(
            False,
            method="local_ml"
        )
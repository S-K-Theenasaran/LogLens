def apply_diagnostic_guidance(report, trigger):

    text = " ".join([
        str(trigger.get("message") or ""),
        str(trigger.get("rawLog") or ""),
    ]).casefold()

    # Never expose unverified AI-generated executable commands.
    report["commands"] = []

    if "40p01" in text or (
        "postgresql" in text and "deadlock" in text
    ):
        report["commands"] = [
            "SHOW deadlock_timeout;",
            "SHOW log_lock_waits;",
            "SELECT pid, wait_event_type, wait_event, pg_blocking_pids(pid) AS blockers FROM pg_stat_activity WHERE wait_event_type = 'Lock';",
        ]

        report["recommendations"] = [
            "Identify the conflicting transactions using authorized PostgreSQL diagnostic logs.",
            "Review transaction lock ordering and minimize transaction duration.",
            "Retry aborted transactions only when the operation is safe to repeat, using bounded backoff.",
            "Reproduce the deadlock in staging before modifying transaction behavior.",
        ]

        report["impact"] = (
            "The recorded database operation encountered a deadlock. "
            "Confirm transaction rollback and retry outcomes; broader impact is unconfirmed."
        )

    elif "jwt" in text and "signature" in text:

        report["recommendations"] = [
            "Check the expected signing algorithm and key identifier against the authentication service configuration.",
            "Review recent key rotation and deployment changes.",
            "Verify signatures locally using the application's trusted authentication library.",
            "Never expose JWT contents or signing secrets in commands, logs or external tools.",
            "Distinguish signature verification failure from expiration and clock-related claim validation.",
        ]

        report["impact"] = (
            "The observed authentication request failed verification. "
            "A wider authentication outage has not been established."
        )

    elif "payment" in text and (
        "timeout" in text or "timed out" in text
    ):
        report["recommendations"] = [
            "Reconcile the transaction with the payment provider before retrying.",
            "Check the provider's authorized transaction-status interface and available request references.",
            "Inspect gateway availability, response latency and configured client timeout.",
            "Retry only when provider-supported idempotency prevents duplicate payment processing.",
        ]

        report["impact"] = (
            "The observed payment request timed out. "
            "The payment outcome and wider transaction impact remain unconfirmed."
        )

    elif any(term in text for term in (
        "out-of-memory", "out of memory", "oom killer", "oomkilled"
    )):
        report["commands"] = [
            "# If using Docker: replace CONTAINER_ID",
            "docker stats --no-stream CONTAINER_ID",
            'docker inspect --format "{{.State.OOMKilled}} {{.HostConfig.Memory}}" CONTAINER_ID',
        ]

        report["recommendations"] = [
            "Check historical memory metrics covering the incident.",
            "Inspect authorized OOM event records and container resource limits.",
            "Profile memory allocation to distinguish leaks from workload spikes.",
            "Review aggregate host capacity before increasing memory limits.",
        ]

        report["impact"] = (
            "The reported memory exhaustion affected the indicated process. "
            "Failure of other workers or jobs is not established."
        )

    else:
        report["recommendations"].insert(
            0,
            "Review these AI-generated suggestions against the actual environment before acting. No locally validated command is available for this incident."
        )

    return report

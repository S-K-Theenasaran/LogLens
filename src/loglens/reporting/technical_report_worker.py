import os
import time
import logging

from loglens.reporting.automatic_reporter import (
    AutomaticReporter
)

from loglens.reporting.groq_reporter import (
    is_reporting_enabled
)


# ==========================================
# LOGGING CONFIGURATION
# ==========================================

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)

logger = logging.getLogger(__name__)


# ==========================================
# WORKER CONFIGURATION
# ==========================================

POLL_INTERVAL = 10

DISCOVERY_INTERVAL = 60

STATUS_INTERVAL = 60

ERROR_RETRY_INTERVAL = 30

DISCOVERY_BATCH_SIZE = 100


# ==========================================
# REPORT WORKER
# ==========================================

class TechnicalReportWorker:

    def __init__(self):

        self.reporter = AutomaticReporter()

        self.running = False

        self.next_discovery = 0

        self.next_status = 0

        self.next_processing = 0

        self.previous_queue_status = None

        self.previous_ai_status = None

        self.configuration_warning_shown = False

    # ==========================================
    # CHECK EXTERNAL AI CONFIGURATION
    # ==========================================

    def check_ai_configuration(self):

        enabled = is_reporting_enabled()

        if enabled != self.previous_ai_status:

            logger.info(
                "External AI enabled: %s",
                enabled
            )

            self.previous_ai_status = enabled

        if not enabled:

            return False

        if not os.getenv("GROQ_API_KEY"):

            if not self.configuration_warning_shown:

                logger.warning(
                    "Groq API key missing. "
                    "Local monitoring remains available."
                )

                self.configuration_warning_shown = True

            return False

        self.configuration_warning_shown = False

        return True

    # ==========================================
    # DISCOVER INCIDENTS
    # ==========================================

    def discover_incidents(self):

        statistics = self.reporter.prepare_reports(
            batch_size=DISCOVERY_BATCH_SIZE
        )

        logger.info(
            "Incident discovery | "
            "Discovered: %s | "
            "Queued: %s | "
            "Cached: %s | "
            "Blocked: %s | "
            "Failed: %s",

            statistics.get("discovered", 0),

            statistics.get("queued", 0),

            statistics.get("cached", 0),

            statistics.get("blocked", 0),

            statistics.get("failed", 0)
        )

        return statistics

    # ==========================================
    # PROCESS NEXT REPORT
    # ==========================================

    def process_report(self):

        result = self.reporter.process_next_job(
            allow_ai=True
        )

        status = result.get("status")

        incident_id = result.get("incident_id")

        if status == "COMPLETED":

            logger.info(
                "Report completed | "
                "Incident: %s | "
                "Title: %s | "
                "Source: %s",

                incident_id,

                result.get("title", "Incident report"),

                result.get("source", "Unknown")
            )

        elif status == "RETRY_SCHEDULED":

            logger.warning(
                "Report retry scheduled | "
                "Incident: %s | "
                "Reason: %s",

                incident_id,

                result.get("reason")
            )

        elif status == "BLOCKED":

            logger.warning(
                "Report requires review | "
                "Incident: %s | "
                "Reason: %s",

                incident_id,

                result.get("reason")
            )

        elif status == "SUPERSEDED":

            logger.info(
                "Outdated report job replaced | "
                "Incident: %s",

                incident_id
            )

        elif status == "LEASE_LOST":

            logger.warning(
                "Report job lease expired | "
                "Incident: %s",

                incident_id
            )

        elif status == "CONFIGURATION_REQUIRED":

            logger.warning(
                "Reporting configuration required | %s",

                result.get("reason")
            )

        elif status not in {

            "NO_AVAILABLE_JOB",

            "AI_DISABLED"
        }:

            logger.warning(
                "Unexpected reporting status: %s",
                status
            )

        return result

    # ==========================================
    # DISPLAY QUEUE STATUS
    # ==========================================

    def display_queue_status(
        self,
        status,
        force=False
    ):

        # Exclude the changing cooldown countdown
        # when comparing queue states.

        queue_counts = {

            "PENDING": status.get("PENDING", 0),

            "PROCESSING": status.get("PROCESSING", 0),

            "COMPLETED": status.get("COMPLETED", 0),

            "BLOCKED": status.get("BLOCKED", 0),

            "SUPERSEDED": status.get("SUPERSEDED", 0)
        }

        changed = (
            queue_counts
            != self.previous_queue_status
        )

        if not force and not changed:

            return

        logger.info(
            "Report queue | "
            "Pending: %s | "
            "Processing: %s | "
            "Completed: %s | "
            "Blocked: %s | "
            "Superseded: %s",

            queue_counts["PENDING"],

            queue_counts["PROCESSING"],

            queue_counts["COMPLETED"],

            queue_counts["BLOCKED"],

            queue_counts["SUPERSEDED"]
        )

        cooldown = status.get(
            "groq_cooldown_seconds", 0
        )

        if cooldown > 0:

            logger.info(
                "External AI cooldown active | "
                "%s seconds remaining | "
                "Local monitoring continues",

                cooldown
            )

        self.previous_queue_status = queue_counts

    # ==========================================
    # EXECUTE SINGLE WORKER CYCLE
    # ==========================================

    def run_cycle(self):

        now = time.monotonic()

        # Discover incidents regardless of
        # external AI availability.

        if now >= self.next_discovery:

            self.next_discovery = (
                now + DISCOVERY_INTERVAL
            )

            self.discover_incidents()

        ai_enabled = self.check_ai_configuration()

        queue_status = self.reporter.queue.get_status()

        cooldown = queue_status.get(
            "groq_cooldown_seconds", 0
        )

        # Continue local monitoring during cooldown.
        # Do not request external reports.

        if (

            ai_enabled

            and cooldown <= 0

            and queue_status.get("PENDING", 0) > 0

            and now >= self.next_processing
        ):

            self.next_processing = (
                now + POLL_INTERVAL
            )

            self.process_report()

            queue_status = (
                self.reporter.queue.get_status()
            )

        # Display status when changed or when
        # the periodic status interval expires.

        now = time.monotonic()

        force_status = (
            now >= self.next_status
        )

        self.display_queue_status(
            queue_status,
            force=force_status
        )

        if force_status:

            self.next_status = (
                now + STATUS_INTERVAL
            )

        return queue_status

    # ==========================================
    # START CONTINUOUS REPORTING
    # ==========================================

    def start(self):

        self.running = True

        logger.info(
            "LogLens Technical Reporting Worker started"
        )

        logger.info(
            "Automatic incident discovery enabled"
        )

        logger.info(
            "Persistent reporting queue enabled"
        )

        logger.info(
            "Primary error classification enabled"
        )

        logger.info(
            "Rate-limit protection enabled"
        )

        logger.info(
            "Press Ctrl+C to stop the worker"
        )

        try:

            while self.running:

                delay = POLL_INTERVAL

                try:

                    self.run_cycle()

                except Exception as error:

                    logger.error(
                        "Reporting cycle failed: %s",

                        type(error).__name__
                    )

                    delay = ERROR_RETRY_INTERVAL

                if self.running:

                    time.sleep(delay)

        except KeyboardInterrupt:

            logger.info(
                "Shutdown requested"
            )

        finally:

            self.running = False

            logger.info(
                "Technical Reporting Worker stopped"
            )

            logger.info(
                "Pending report jobs remain stored "
                "in the persistent queue"
            )

    # ==========================================
    # STOP WORKER
    # ==========================================

    def stop(self):

        self.running = False


# ==========================================
# WORKER ENTRY POINT
# ==========================================

def start_worker():

    worker = TechnicalReportWorker()

    worker.start()


if __name__ == "__main__":

    start_worker()
import os
import time
import secrets
import logging
import re

from pathlib import Path

from dotenv import dotenv_values

from sqlalchemy import (
    select,
    update,
    and_,
    or_,
    case,
)

from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError

from database.connection import SessionLocal

from database.models import (
    User,
    Incident,
    Log,
    SlackPreference,
    SlackDelivery,
)


# ==========================================
# CONFIGURATION
# ==========================================

ROOT_DIR = Path(__file__).resolve().parents[2]

CONFIG = dotenv_values(ROOT_DIR / ".env")

POLL_INTERVAL = 0.25

MAX_ATTEMPTS = 5

LEASE_SECONDS = 120

MESSAGE_INTERVAL = 1.1


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)

logger = logging.getLogger("loglens.slack")


SEVERITY_COLUMNS = {
    "critical": SlackPreference.critical_enabled,
    "high": SlackPreference.high_enabled,
    "medium": SlackPreference.medium_enabled,
    "low": SlackPreference.low_enabled,
}


SEVERITY_ICONS = {
    "critical": ":rotating_light:",
    "high": ":warning:",
    "medium": ":large_yellow_circle:",
    "low": ":large_blue_circle:",
}


# Only approved incident titles are sent externally.
# Unknown titles may contain sensitive log content.

SAFE_TITLES = {
    'Application Crash',
    'Application Exception',
    'Authentication Failure',
    'Backend Heartbeat Failure',
    'Background Operation Failure',
    'Background Task Failure',
    'Cache Refresh Failure',
    'Connection Interrupted',
    'Database Connection Failure',
    'Database Connection Pool Exhausted',
    'Database Connection Pool Exhaustion',
    'Database Deadlock',
    'Database Lock Wait Timeout',
    'Database Timeout',
    'Database Unavailable',
    'Disk Full',
    'Disk Space Exhaustion',
    'Failed Login Attempt',
    'High CPU Usage',
    'High Memory Usage',
    'Memory Exhaustion',
    'Network Connection Failure',
    'Payment Failure',
    'Payment Processing Failure',
    'Potential Brute Force Attack',
    'Potential SQL Injection',
    'Security Incident',
    'Server Crash',
    'Service Unavailable',
    'Storage Failure',
}


PERMANENT_ERRORS = {
    "invalid_auth",
    "token_revoked",
    "account_inactive",
    "user_not_found",
    "user_disabled",
    "channel_not_found",
    "missing_scope",
    "not_allowed_token_type",
    "no_permission",
    "cannot_dm_bot",
}


def get_config(name):

    return os.getenv(name) or CONFIG.get(name)


# ==========================================
# INITIALIZE SLACK CLIENT
# ==========================================

def initialize_slack():

    enabled = str(
        get_config("SLACK_ENABLED")
    ).lower() == "true"

    token = get_config("SLACK_BOT_TOKEN")

    team_id = get_config("SLACK_TEAM_ID")

    if not enabled:

        raise RuntimeError(
            "Slack integration is disabled."
        )

    if not token or not team_id:

        raise RuntimeError(
            "Slack configuration is incomplete."
        )

    client = WebClient(
        token=token,
        timeout=10,

        # Retries are managed by our database queue.
        retry_handlers=[],
    )

    result = client.auth_test()

    if result["team_id"] != team_id:

        raise RuntimeError(
            "Slack workspace mismatch."
        )

    logger.info(
        "Slack authentication successful"
    )

    logger.info(
        "Connected workspace: %s",
        result["team"],
    )

    return client, team_id


# ==========================================
# CLAIM NEXT QUEUED NOTIFICATION
# ==========================================

def claim_delivery():

    now = int(time.time())

    lease_token = secrets.token_hex(24)

    with SessionLocal.begin() as db:

        # Resolve expired jobs that have exhausted
        # their permitted delivery attempts.

        db.execute(

            update(SlackDelivery)

            .where(
                SlackDelivery.status == "sending",
                SlackDelivery.lease_until <= now,
                SlackDelivery.attempts >= MAX_ATTEMPTS,
            )

            .values(
                status="failed",
                last_error="Delivery lease expired.",
                lease_token=None,
                lease_until=None,
            )

        )


        eligible = or_(

            and_(
                SlackDelivery.status.in_(
                    ["pending", "retrying"]
                ),
                SlackDelivery.next_attempt_at <= now,
            ),

            and_(
                SlackDelivery.status == "sending",
                SlackDelivery.lease_until <= now,
            ),

        )


        priority = case(

            (SlackDelivery.severity == "critical", 0),

            (SlackDelivery.severity == "high", 1),

            (SlackDelivery.severity == "medium", 2),

            else_=3,

        )


        next_id = (

            select(SlackDelivery.id)

            .where(
                eligible,
                SlackDelivery.attempts < MAX_ATTEMPTS,
            )

            .order_by(
                priority,
                SlackDelivery.created_at,
                SlackDelivery.id,
            )

            .limit(1)

            .scalar_subquery()

        )


        result = db.execute(

            update(SlackDelivery)

            .where(
                SlackDelivery.id == next_id,
            )

            .values(

                status="sending",

                attempts=SlackDelivery.attempts + 1,

                lease_token=lease_token,

                lease_until=now + LEASE_SECONDS,

            )

            .returning(SlackDelivery.id)

        ).scalar_one_or_none()


        if result is None:

            return None


        return result, lease_token


# ==========================================
# REVALIDATE RECIPIENT PREFERENCES
# ==========================================

def get_delivery(delivery_id, lease_token, team_id):

    with SessionLocal() as db:

        delivery = db.get(
            SlackDelivery,
            delivery_id,
        )

        if delivery is None:
            return None

        if (
            delivery.status != "sending"
            or delivery.lease_token != lease_token
            or delivery.lease_until is None
            or delivery.lease_until <= int(time.time())
        ):
            return None

        if delivery.slack_team_id != team_id:
            return None

        preference_column = SEVERITY_COLUMNS.get(
            delivery.severity
        )

        if preference_column is None:
            return None


        recipient = db.scalar(

            select(SlackPreference)

            .join(
                User,
                User.id == SlackPreference.user_id,
            )

            .where(

                User.id == delivery.user_id,

                User.is_active.is_(True),

                SlackPreference.slack_enabled.is_(True),

                SlackPreference.slack_user_id
                == delivery.slack_user_id,

                SlackPreference.slack_team_id
                == delivery.slack_team_id,

                preference_column.is_(True),

            )

        )

        if recipient is None:
            return None


        incident = db.get(
            Incident,
            delivery.incident_id,
        )

        if incident is None:
            return None
        log = db.get(Log, incident.log_id)
        if log is None or log.owner_id is None or log.owner_id != delivery.user_id:
            return None


        title = incident.title

        if title not in SAFE_TITLES:

            title = "Application error detected"


        return {

            "id": delivery.id,

            "incident_id": delivery.incident_id,

            "slack_user_id": delivery.slack_user_id,

            "severity": delivery.severity,

            "attempts": delivery.attempts,

            "title": title,

            "incident_status": incident.status,

        }


# ==========================================
# UPDATE DELIVERY STATUS
# ==========================================

def update_delivery(
    delivery_id,
    lease_token,
    status,
    **values,
):

    with SessionLocal.begin() as db:

        result = db.execute(

            update(SlackDelivery)

            .where(

                SlackDelivery.id == delivery_id,

                SlackDelivery.status == "sending",

                SlackDelivery.lease_token
                == lease_token,

            )

            .values(

                status=status,

                lease_token=None,

                lease_until=None,

                **values,

            )

        )

        return result.rowcount == 1


# ==========================================
# BUILD SAFE SLACK MESSAGE
# ==========================================

def build_message(delivery):

    severity = str(delivery.get("severity") or "").lower()

    if severity not in SEVERITY_ICONS:
        severity = "unknown"

    title = delivery.get("title")

    if not isinstance(title, str) or title not in SAFE_TITLES:
        title = "Application error detected"

    incident_id = str(delivery.get("incident_id") or "")

    if not re.fullmatch(
        r"incident-[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}",
        incident_id
    ):
        incident_id = "Unavailable"

    status = {
        "investigating": "Investigation queued or in progress",
        "completed": "Investigation completed",
        "failed": "Investigation unavailable",
    }.get(delivery.get("incident_status"), "Investigation pending")

    icon = SEVERITY_ICONS.get(severity, ":warning:")

    return (
        f"{icon} *LogLens Error Alert*\n\n"
        f"*Severity:* {severity.upper()}\n"
        f"*Problem:* {title}\n"
        f"*Status:* {status}\n"
        f"*Incident ID:* `{incident_id}`\n\n"
        "Open LogLens to review the original logs, "
        "technical findings and recommended solutions."
    )


# ==========================================
# RETRY SCHEDULING
# ==========================================

def schedule_retry(
    delivery,
    lease_token,
    reason,
    retry_after=0,
    permanent=False,
):

    attempts = delivery["attempts"]

    if permanent or attempts >= MAX_ATTEMPTS:

        update_delivery(

            delivery["id"],

            lease_token,

            "failed",

            last_error=reason[:500],

        )

        logger.warning(

            "SLACK FAILED | Delivery: %s | Reason: %s",

            delivery["id"],

            reason,

        )

        return


    delay = max(

        min(300, 2 ** attempts),

        retry_after,

    )


    update_delivery(

        delivery["id"],

        lease_token,

        "retrying",

        next_attempt_at=int(time.time()) + delay,

        last_error=reason[:500],

    )


    logger.warning(

        "SLACK RETRY | Delivery: %s | Delay: %ss",

        delivery["id"],

        delay,

    )


# ==========================================
# HANDLE SLACK RATE LIMITS
# ==========================================

def get_retry_after(response):

    headers = response.headers or {}

    for key, value in headers.items():

        if key.lower() == "retry-after":

            if isinstance(value, (list, tuple)):

                value = value[0] if value else 60

            try:

                return max(1, int(value))

            except (ValueError, TypeError):

                return 60

    return 60


# ==========================================
# SEND PERSONALIZED NOTIFICATION
# ==========================================

def process_delivery(
    client,
    team_id,
    delivery_id,
    lease_token,
):

    delivery = get_delivery(
        delivery_id,
        lease_token,
        team_id,
    )


    if delivery is None:

        update_delivery(

            delivery_id,

            lease_token,

            "cancelled",

            last_error=(
                "Recipient no longer eligible."
            ),

        )

        logger.info(
            "SLACK CANCELLED | Delivery: %s",
            delivery_id,
        )

        return 0


    try:

        conversation = client.conversations_open(

            users=delivery["slack_user_id"]

        )

        channel_id = conversation["channel"]["id"]


        # Check preferences again immediately
        # before sending the actual message.

        current_delivery = get_delivery(

            delivery_id,

            lease_token,

            team_id,

        )


        if current_delivery is None:

            update_delivery(

                delivery_id,

                lease_token,

                "cancelled",

                last_error=(
                    "Recipient preferences changed."
                ),

            )

            return 0


        result = client.chat_postMessage(

            channel=channel_id,

            text=build_message(current_delivery),

            unfurl_links=False,

            unfurl_media=False,

        )


    except SlackApiError as error:

        reason = str(

            error.response.get(
                "error",
                "slack_api_error",
            )

        )


        if error.response.status_code == 429:

            delay = get_retry_after(
                error.response
            )

            schedule_retry(

                delivery,

                lease_token,

                "rate_limited",

                retry_after=delay,

            )

            return delay


        schedule_retry(

            delivery,

            lease_token,

            reason,

            permanent=reason in PERMANENT_ERRORS,

        )

        return 0


    except Exception as error:

        # Do not log tokens or full request contents.

        schedule_retry(

            delivery,

            lease_token,

            type(error).__name__,

        )

        return 0


    updated = update_delivery(

        delivery_id,

        lease_token,

        "sent",

        sent_at=int(time.time()),

        slack_message_ts=result["ts"],

        last_error=None,

    )


    if updated:

        logger.info(

            "SLACK SENT | Severity: %s | Incident: %s",

            delivery["severity"].upper(),

            delivery["incident_id"],

        )

    else:

        logger.warning(

            "Slack accepted message but delivery "
            "state could not be confirmed | ID: %s",

            delivery_id,

        )


    return 0


# ==========================================
# CONTINUOUS DELIVERY WORKER
# ==========================================

def run_worker():

    try:

        client, team_id = initialize_slack()

    except Exception as error:

        logger.error(

            "Slack worker initialization failed: %s",

            type(error).__name__,

        )

        return


    logger.info(
        "LogLens Slack delivery worker started"
    )

    logger.info(
        "Persistent notification queue enabled"
    )

    logger.info(
        "Personalized severity filtering enabled"
    )


    try:

        while True:

            try:

                job = claim_delivery()

                if job is None:

                    time.sleep(POLL_INTERVAL)

                    continue


                delivery_id, lease_token = job


                retry_delay = process_delivery(

                    client,

                    team_id,

                    delivery_id,

                    lease_token,

                )


                time.sleep(

                    max(
                        MESSAGE_INTERVAL,
                        retry_delay,
                    )

                )


            except Exception as error:

                logger.error(

                    "Slack worker error: %s",

                    type(error).__name__,

                )

                time.sleep(2)


    except KeyboardInterrupt:

        logger.info(
            "Slack delivery worker stopped"
        )


if __name__ == "__main__":

    run_worker()
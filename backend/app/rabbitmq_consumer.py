import asyncio
import json
import logging
import os
import re
import time

from collections import deque
from datetime import datetime, timezone
from uuid import uuid4

import aio_pika

from app.event_stream import event_stream
from app.privacy import sanitize_text
from database.repository import save_log, resolve_log_owner


logger = logging.getLogger("loglens.rabbitmq")

RABBITMQ_URL = os.getenv(
    "RABBITMQ_URL",
    "amqp://guest:guest@127.0.0.1:5672/"
)

QUEUE_NAME = "loglens.raw_logs"


def parse_message(payload, message_id=None):

    raw_log = payload.get("raw_log")

    if not isinstance(raw_log, str) or not raw_log.strip():
        raise ValueError("Missing or invalid raw_log")

    level_match = re.search(
        r"^\s*(?:\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\s+)?"
        r"\[?(INFO|DEBUG|WARNING|WARN|ERROR|CRITICAL|FATAL)\b",
        raw_log,
        re.IGNORECASE
    )

    timestamp_match = re.match(
        r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}",
        raw_log
    )

    component_match = re.search(
        r"^\s*(?:\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}\s+)?"
        r"\[?(?:INFO|DEBUG|WARNING|WARN|ERROR|CRITICAL|FATAL)\]?"
        r"\s+(?:\[([^\]]+)\]|([\w.-]+))",
        raw_log,
        re.IGNORECASE
    )

    level = payload.get("level") or (
        level_match.group(1)
        if level_match else "UNKNOWN"
    )

    received_at = datetime.now(timezone.utc).isoformat()

    timestamp = payload.get("timestamp") or (
        timestamp_match.group(0).replace(" ", "T")
        if timestamp_match else received_at
    )

    component = None

    if component_match:
        component = (
            component_match.group(1)
            or component_match.group(2)
        )

    application = (
        payload.get("application")
        or payload.get("component")
        or payload.get("service")
        or component
        or "Unknown application"
    )

    application_id = payload.get("registered_application_id")
    if application_id is not None and (
        type(application_id) is not int or application_id <= 0
    ):
        raise ValueError("Invalid registered application identity")

    # Defense in depth for direct broker messages.
    safe_raw_log = sanitize_text(
        raw_log,
        redact_network_addresses=False
    )

    if not isinstance(application, str) or len(application) > 255:
        raise ValueError("Invalid application name")

    level = str(level).upper()

    if level not in {
        "INFO", "DEBUG", "WARN", "WARNING",
        "ERROR", "CRITICAL", "FATAL", "UNKNOWN"
    }:
        level = "UNKNOWN"

    timestamp = sanitize_text(
        timestamp,
        redact_network_addresses=False
    )

    return {
        "registeredApplicationId": application_id,
        "id": message_id or str(uuid4()),
        "timestamp": timestamp,
        "receivedAt": received_at,
        "application": application,
        "level": str(level).upper(),
        "message": safe_raw_log,
        "rawLog": safe_raw_log,
        "isError": None
    }

def find_related_logs(log, recent_logs):

    current_time = time.monotonic()

    application = log["application"]
    owner_id = log.get("ownerId")
    application_id = log.get("registeredApplicationId")

    if owner_id is None or application_id is None or application == "Unknown application":
        return []

    related = []

    for received_time, previous in reversed(recent_logs):

        # Consider logs received within five minutes.
        if current_time - received_time > 300:
            break

        if (
            previous.get("ownerId") != owner_id
            or previous.get("registeredApplicationId") != application_id
            or previous["application"] != application
        ):
            continue

        if previous["id"] == log["id"]:
            continue

        related.append(previous)

        if len(related) >= 8:
            break

    return related


async def update_status(services, status):

    services["rabbitmq"] = status

    await event_stream.publish(
        "status.updated",
        services.copy()
    )


async def consume_logs(services, detector, investigator):

    # Retain recent captured logs for investigation.
    recent_logs = deque(maxlen=1000)

    while True:

        try:

            connection = await aio_pika.connect(
                RABBITMQ_URL,
                timeout=5
            )

            async with connection:

                channel = await connection.channel()

                await channel.set_qos(
                    prefetch_count=50
                )

                queue = await channel.declare_queue(
                    QUEUE_NAME,
                    passive=True
                )

                async with queue.iterator() as messages:

                    await update_status(
                        services,
                        "connected"
                    )

                    logger.info(
                        "Connected to RabbitMQ queue: %s",
                        QUEUE_NAME
                    )

                    async for message in messages:

                        try:

                            payload = json.loads(
                                message.body.decode("utf-8")
                            )

                            if not isinstance(payload, dict):
                                raise ValueError(
                                    "Expected JSON object"
                                )

                            log = parse_message(
                                payload,
                                message.message_id
                            )
                            log["ownerId"] = await asyncio.to_thread(
                                resolve_log_owner,
                                log["registeredApplicationId"],
                                log["application"],
                            )

                        except (
                            ValueError,
                            TypeError,
                            UnicodeDecodeError
                        ) as error:

                            logger.warning(
                                "Invalid log message: %s",
                                type(error).__name__
                            )

                            await message.reject(
                                requeue=False
                            )

                            continue

                        async with message.process(
                            requeue=True
                        ):

                            # Local AI classification.
                            result = detector.classify(log)

                            log["isError"] = result["isError"]
                            log["severity"] = result["severity"]

                            log["detectionMethod"] = (
                                result["detectionMethod"]
                            )

                            # Create an incident if an error
                            # has been detected.
                            incident = None

                            if result["isError"]:

                                # Search evidence only for detected errors.
                                related_logs = find_related_logs(
                                    log,
                                    recent_logs
                                )

                                incident = {
                                    "id": f"incident-{log['id']}",
                                    "title": result["title"],
                                    "severity": result["severity"],
                                    "log": log,
                                    "status": "investigating",
                                    "report": None
                                }

                            # Permanently save the log,
                            # incident and user notifications.
                            saved = await asyncio.to_thread(
                                save_log,
                                log,
                                incident
                            )
                            if not saved or log["ownerId"] is None:
                                # Duplicate or unassigned legacy log: no customer
                                # events, notifications or external investigation.
                                continue

                            # Retain recent logs in memory.
                            recent_logs.append(
                                (time.monotonic(), log)
                            )

                            # Publish the captured log.
                            await event_stream.publish(
                                "log.received",
                                log,
                                owner_id=log["ownerId"],
                            )

                            logger.info(
                                "LOG SAVED | %s | %s",
                                log["level"],
                                log["id"]
                            )

                            # Normal logs need no investigation.
                            if incident is None:
                                continue

                            # Notify React before contacting Groq.
                            await event_stream.publish(
                                "error.detected",
                                incident,
                                owner_id=log["ownerId"],
                            )

                            logger.warning(
                                "ERROR DETECTED | %s | %s",
                                incident["severity"],
                                incident["title"]
                            )

                            logger.info(
                                "Related captured logs: %s",
                                len(related_logs)
                            )

                            # Start independent AI investigation.
                            await investigator.submit(
                                incident,
                                related_logs
                            )

        except asyncio.CancelledError:

            raise

        except Exception as error:

            logger.exception(
                "RabbitMQ consumer error: %s",
                error
            )

        finally:

            await update_status(
                services,
                "disconnected"
            )

        await asyncio.sleep(3)
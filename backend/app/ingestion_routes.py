
import asyncio
from app.privacy import sanitize_text
import logging

from database.connection import SessionLocal
from database.models import RegisteredApplication, utc_now
from sqlalchemy import update
from sqlalchemy.exc import SQLAlchemyError

from app.application_routes import authenticate_application_key

import os
import secrets

from pathlib import Path
from datetime import datetime, timezone
from typing import Literal

from dotenv import load_dotenv

from fastapi import (
    APIRouter,
    HTTPException,
    Security,
)

from fastapi.security import APIKeyHeader

from pydantic import (
    BaseModel,
    Field,
    field_validator,
    ConfigDict,
)

from app.rabbitmq_publisher import (
    publish_logs,
    PublishFailed,
)


# ==========================================
# CONFIGURATION
# ==========================================

ROOT_DIR = Path(__file__).resolve().parents[2]

load_dotenv(ROOT_DIR / ".env")


router = APIRouter(
    prefix="/api/logs",
    tags=["Log Ingestion"]
)


api_key_header = APIKeyHeader(
    name="X-API-Key",
    auto_error=False
)


# ==========================================
# API KEY AUTHENTICATION
# ==========================================


def verify_api_key(
    api_key: str | None = Security(api_key_header)
):

    if not api_key:

        raise HTTPException(
            401,
            "Missing or invalid API key."
        )

    expected_key = os.getenv("LOGLENS_API_KEY")

    legacy_enabled = os.getenv(
        "LOGLENS_ALLOW_LEGACY_INGESTION",
        "false"
    ).lower() == "true"

    if (
        legacy_enabled
        and expected_key
        and secrets.compare_digest(
            api_key.encode("utf-8"),
            expected_key.encode("utf-8")
        )
    ):

        return (None, None)

    try:
        with SessionLocal() as db:

            application = authenticate_application_key(
                db, api_key
            )

            if application is not None:

                return (
                    application.id,
                    application.name
                )

    except SQLAlchemyError:
        logging.warning("Application authentication database unavailable")
        raise HTTPException(503, "Log ingestion temporarily unavailable") from None

    raise HTTPException(
        401,
        "Missing or invalid API key."
    )


def enforce_application(identity, logs):

    application_id, application_name = identity

    if application_id is None:
        return

    if any(
        log.application != application_name
        for log in logs
    ):

        raise HTTPException(
            403,
            "API key is not authorized for this application."
        )


def record_acceptance(application_id):

    if application_id is None:
        return

    try:

        with SessionLocal.begin() as db:

            db.execute(
                update(RegisteredApplication)
                .where(
                    RegisteredApplication.id == application_id
                )
                .values(
                    last_accepted_at=utc_now()
                )
            )

    except SQLAlchemyError:

        logging.warning(
            "Application acceptance timestamp update failed"
        )


# ==========================================
# LOG REQUEST MODEL
# ==========================================

class LogRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    application: str = Field(
        min_length=1,
        max_length=255
    )

    level: Literal[
        "DEBUG",
        "INFO",
        "WARN",
        "WARNING",
        "ERROR",
        "CRITICAL",
        "FATAL"
    ]

    message: str = Field(
        min_length=1,
        max_length=16000
    )

    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(
            timezone.utc
        )
    )


    @field_validator("application")
    @classmethod
    def validate_application(cls, value):

        value = value.strip()

        if (
            not value
            or "\n" in value
            or "\r" in value
        ):

            raise ValueError(
                "Invalid application name"
            )

        return value


    @field_validator("message")
    @classmethod
    def validate_message(cls, value):

        if not value.strip():

            raise ValueError(
                "Log message cannot be empty"
            )

        return value


    @field_validator("timestamp")
    @classmethod
    def validate_timestamp(cls, value):

        if (
            value.tzinfo is None
            or value.utcoffset() is None
        ):

            raise ValueError(
                "Timestamp must include a timezone"
            )

        return value.astimezone(timezone.utc)


# ==========================================
# BATCH REQUEST MODEL
# ==========================================

class BatchLogRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    logs: list[LogRequest] = Field(
        min_length=1,
        max_length=50
    )


# ==========================================
# BUILD CONSUMER-COMPATIBLE MESSAGE
# ==========================================

def build_payload(log, application_id):

    safe_message = sanitize_text(
        log.message,
        redact_network_addresses=False
    )

    timestamp = log.timestamp.isoformat()

    raw_timestamp = log.timestamp.strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    raw_log = (
        f"{raw_timestamp} "
        f"{log.level} "
        f"[{log.application}] "
        f"{safe_message}"
    )

    return {

        "raw_log": raw_log,
        "registered_application_id": application_id,
        "application": log.application,

        "level": log.level,

        "timestamp": timestamp

    }


# ==========================================
# PUBLISH AND HANDLE FAILURES
# ==========================================

async def submit_logs(logs, application_id):

    payloads = [
        build_payload(log, application_id)
        for log in logs
    ]

    try:

        return await publish_logs(payloads)

    except PublishFailed as error:

        raise HTTPException(

            status_code=503,

            detail={

                "message": (
                    "Log publication could not "
                    "be fully confirmed."
                ),

                "acceptedCount": len(
                    error.accepted_ids
                ),

                "acceptedLogIds":
                    error.accepted_ids,

                "uncertainLogId":
                    error.uncertain_id,

                "uncertainLogIds": error.uncertain_ids,
                "acceptedIndexes": error.accepted_indexes,
                "uncertainIndexes": error.uncertain_indexes,
                "unattemptedIndexes": error.unattempted_indexes,

                "uncertainLogIds": error.uncertain_ids,
                "acceptedIndexes": error.accepted_indexes,
                "uncertainIndexes": error.uncertain_indexes,
                "unattemptedIndexes": error.unattempted_indexes

            }

        ) from error


# ==========================================
# SINGLE LOG INGESTION
# ==========================================

@router.post(
    "/ingest",
    status_code=202,
)
async def ingest_log(
    request: LogRequest,
    identity: tuple = Security(verify_api_key)
):

    enforce_application(identity, [request])

    log_ids = await submit_logs([request], identity[0])

    await asyncio.to_thread(
        record_acceptance, identity[0]
    )

    return {

        "status": "accepted",

        "message": (
            "Log accepted for processing."
        ),

        "logId": log_ids[0]

    }


# ==========================================
# BATCH LOG INGESTION
# ==========================================

@router.post(
    "/batch",
    status_code=202,
)
async def ingest_batch(
    request: BatchLogRequest,
    identity: tuple = Security(verify_api_key)
):

    enforce_application(identity, request.logs)

    log_ids = await submit_logs(
        request.logs, identity[0]
    )

    await asyncio.to_thread(
        record_acceptance, identity[0]
    )

    return {

        "status": "accepted",

        "acceptedCount": len(log_ids),

        "logIds": log_ids

    }
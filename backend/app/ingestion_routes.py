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
    api_key: str | None = Security(
        api_key_header
    )
):

    expected_key = os.getenv("LOGLENS_API_KEY")

    if not expected_key:

        raise HTTPException(
            status_code=503,
            detail="Log ingestion is not configured."
        )

    if (
        not api_key
        or not secrets.compare_digest(
            api_key.encode("utf-8"),
            expected_key.encode("utf-8")
        )
    ):

        raise HTTPException(
            status_code=401,
            detail="Missing or invalid API key."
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

def build_payload(log):

    timestamp = log.timestamp.isoformat()

    raw_timestamp = log.timestamp.strftime(
        "%Y-%m-%d %H:%M:%S"
    )

    raw_log = (
        f"{raw_timestamp} "
        f"{log.level} "
        f"[{log.application}] "
        f"{log.message}"
    )

    return {

        "raw_log": raw_log,

        "application": log.application,

        "level": log.level,

        "timestamp": timestamp

    }


# ==========================================
# PUBLISH AND HANDLE FAILURES
# ==========================================

async def submit_logs(logs):

    payloads = [
        build_payload(log)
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
                    error.uncertain_id

            }

        ) from error


# ==========================================
# SINGLE LOG INGESTION
# ==========================================

@router.post(
    "/ingest",
    status_code=202,
    dependencies=[Security(verify_api_key)]
)
async def ingest_log(request: LogRequest):

    log_ids = await submit_logs([request])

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
    dependencies=[Security(verify_api_key)]
)
async def ingest_batch(
    request: BatchLogRequest
):

    log_ids = await submit_logs(
        request.logs
    )

    return {

        "status": "accepted",

        "acceptedCount": len(log_ids),

        "logIds": log_ids

    }
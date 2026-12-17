import json
import re
import shlex

from functools import lru_cache
from pathlib import Path

from fastapi import HTTPException
from pydantic import BaseModel, Field

from app.local_ai import (
    LocalErrorDetector,
    normalize_message
)

from app.sample_learning import reference_key


MAX_BYTES = 10 * 1024 * 1024
MAX_RECORDS = 100000
MAX_CANDIDATES = 1000


class FileAnalysisRequest(BaseModel):

    filename: str = Field(
        min_length=1,
        max_length=255
    )

    content: str = Field(
        min_length=1,
        max_length=MAX_BYTES
    )

    application: str = Field(
        default="",
        max_length=255
    )


@lru_cache(maxsize=1)
def analysis_detector():

    return LocalErrorDetector()


def parse_record(record, default_app):

    if isinstance(record, dict):

        message = record.get(
            "message",
            record.get("msg", record.get("log", ""))
        )

        if not isinstance(message, str):
            return None

        return {
            "application": str(
                record.get("application")
                or record.get("service")
                or record.get("component")
                or default_app
            ),
            "level": str(
                record.get("level")
                or record.get("severity")
                or ""
            ).upper(),
            "message": message.strip()
        }

    if not isinstance(record, str):
        return None

    text = record.strip()

    if not text:
        return None

    # JSON-formatted log line.
    if text.startswith("{"):

        try:
            parsed = json.loads(text)

            if isinstance(parsed, dict):
                return parse_record(parsed, default_app)

        except json.JSONDecodeError:
            pass

    # Docker and logfmt-style entries.
    if re.search(r"\blevel=", text, re.I):

        try:

            fields = dict(
                token.split("=", 1)
                for token in shlex.split(text)
                if "=" in token
            )

            if fields.get("msg") or fields.get("message"):
                return parse_record(fields, default_app)

        except ValueError:
            pass


    # Docker Desktop timestamp and level format.

    docker_match = re.match(
        r"^\[\d{4}-\d{2}-\d{2}T"
        r"\d{2}:\d{2}:\d{2}"
        r"(?:\.\d+)?"
        r"(?:Z|[+-]\d{2}:\d{2})\]"
        r"(?:\[([A-Z]+)\])?\s*(.*)$",
        text,
        re.IGNORECASE
    )

    if docker_match:

        docker_level_map = {
            "T": "TRACE",
            "D": "DEBUG",
            "I": "INFO",
            "W": "WARNING",
            "E": "ERROR",
            "F": "FATAL",
            "C": "CRITICAL"
        }

        raw_level = (
            docker_match.group(1) or ""
        ).upper()

        return {
            "application": default_app,
            "level": docker_level_map.get(
                raw_level,
                raw_level
            ),
            "message": docker_match.group(2).strip()
        }

    # Conventional application log.
    match = re.match(
        r"^(?:\d{4}-\d{2}-\d{2}[T ]"
        r"\d{2}:\d{2}:\d{2}"
        r"(?:[.,]\d+)?"
        r"(?:Z|[+-]\d{2}:\d{2})?\s+)?"
        r"\[?(TRACE|DEBUG|INFO|WARN|WARNING|"
        r"ERROR|CRITICAL|FATAL)\]?"
        r"(?:\s*[:|-]\s*|\s+)"
        r"(?:\[([^\]]+)\]\s*)?"
        r"(.*)$",
        text,
        re.IGNORECASE
    )

    if match:

        return {
            "application": match.group(2) or default_app,
            "level": match.group(1).upper(),
            "message": match.group(3).strip()
        }

    # Unstructured messages can still be
    # examined by the existing local classifier.
    return {
        "application": default_app,
        "level": "",
        "message": text
    }


def read_records(request):

    extension = Path(
        request.filename
    ).suffix.lower()

    if extension not in {".log", ".txt", ".json"}:

        raise HTTPException(
            400,
            "Supported formats: .log, .txt and .json."
        )

    if len(request.content.encode("utf-8")) > MAX_BYTES:

        raise HTTPException(
            413,
            "Maximum file size is 10 MB."
        )

    content = request.content.lstrip("\ufeff")

    if extension == ".json":

        try:
            data = json.loads(content)

        except json.JSONDecodeError:

            raise HTTPException(
                400,
                "Invalid JSON file."
            )

        if isinstance(data, dict):

            data = data.get(
                "logs",
                data.get("examples", [data])
            )

        if not isinstance(data, list):

            raise HTTPException(
                400,
                "JSON must contain a list of log records."
            )

        records = data

    else:

        records = [
            line.strip()
            for line in content.splitlines()
            if line.strip()
        ]

    if len(records) > MAX_RECORDS:

        raise HTTPException(
            400,
            "File exceeds the 100,000-record limit."
        )

    if not records:

        raise HTTPException(
            400,
            "The uploaded file is empty."
        )

    return records


def analyse_file(request):

    records = read_records(request)

    default_app = (
        request.application.strip()
        or Path(request.filename).stem
    )[:255]

    detector = analysis_detector()

    candidates = {}

    detected = 0
    not_flagged = 0
    skipped = 0

    for record in records:

        log = parse_record(
            record,
            default_app
        )

        if (
            not log
            or not log["message"]
            or len(log["message"]) > 2000
            or len(log["application"]) > 255
        ):

            skipped += 1
            continue

        result = detector.classify(log)

        if not result["isError"]:

            not_flagged += 1
            continue

        detected += 1

        clean = normalize_message(
            log["message"],
            log["application"]
        )

        if not clean:

            skipped += 1
            detected -= 1
            continue

        key = reference_key(
            log["application"],
            clean
        )

        if key in candidates:

            candidates[key]["occurrences"] += 1
            continue

        severity = result.get("severity") or "Medium"

        if severity not in {
            "Low", "Medium", "High", "Critical"
        }:

            severity = "Medium"

        candidates[key] = {
            "title": str(
                result.get("title")
                or "Unclassified error"
            )[:150],
            "application": log["application"],
            "message": log["message"],
            "severity": severity,
            "note": "",
            "occurrences": 1,
            "detectionMethod": result.get(
                "detectionMethod"
            ),
            "reviewRequired": True
        }

    ranking = {
        "Critical": 4,
        "High": 3,
        "Medium": 2,
        "Low": 1
    }

    ordered = sorted(
        candidates.values(),
        key=lambda item: (
            ranking[item["severity"]],
            item["occurrences"]
        ),
        reverse=True
    )

    return {
        "filename": request.filename,
        "recordsReceived": len(records),
        "recordsAnalysed": len(records) - skipped,
        "errorsDetected": detected,
        "notFlagged": not_flagged,
        "skipped": skipped,
        "uniqueCandidates": len(ordered),
        "candidatesOmitted": max(
            0,
            len(ordered) - MAX_CANDIDATES
        ),
        "candidates": ordered[:MAX_CANDIDATES],
        "status": "review_required"
    }

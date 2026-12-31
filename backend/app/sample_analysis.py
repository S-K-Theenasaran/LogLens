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
from app.privacy import sanitize_text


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


    serviceOnly: bool = False
    previewOnly: bool = False


@lru_cache(maxsize=1)
def analysis_detector():

    return LocalErrorDetector()


def _parse_record(record, default_app, component_labels=False):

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
                or (record.get("component") if not component_labels else None)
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

    if component_labels and "\n" in text:

        # Analyse the primary event, not its window metadata.
        text = text.splitlines()[0]

    if not text:
        return None

    # JSON-formatted log line.
    if text.startswith("{"):

        try:
            parsed = json.loads(text)

            if isinstance(parsed, dict):
                return _parse_record(parsed, default_app, component_labels)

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
                return _parse_record(fields, default_app, component_labels)

        except ValueError:
            pass


    # Docker backend component format.

    backend_match = re.match(
        r"^\[\d{4}-\d{2}-\d{2}[T ]"
        r"\d{2}:\d{2}:\d{2}"
        r"(?:[.,]\d+)?"
        r"(?:Z|[+-]\d{2}:\d{2})?\]"
        r"\s*\[(com\.docker\.backend\.exe(?:\.[^\]\r\n]+)?)\]"
        r"\s*(.*)$",
        text,
        re.IGNORECASE
    )

    if backend_match:

        component = backend_match.group(1)
        message = backend_match.group(2).strip()
        level = ""

        explicit = re.match(
            r"^\[(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|"
            r"CRITICAL|FATAL|[TDIWEFC])\]\s*(.*)$",
            message,
            re.IGNORECASE
        )

        if not explicit:

            explicit = re.match(
                r"^(TRACE|DEBUG|INFO|WARN|WARNING|ERROR|"
                r"CRITICAL|FATAL)\s*:\s*(.*)$",
                message,
                re.IGNORECASE
            )

        if explicit:

            raw_level = explicit.group(1).upper()

            level = {
                "T": "TRACE",
                "D": "DEBUG",
                "I": "INFO",
                "W": "WARNING",
                "E": "ERROR",
                "F": "FATAL",
                "C": "CRITICAL",
                "WARN": "WARNING"
            }.get(raw_level, raw_level)

            message = explicit.group(2).strip()

        return {
            "application": default_app,
            "component": component,
            "format": "docker_backend_component",
            "level": level,
            "message": message
        }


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
            "application": (
                default_app if component_labels
                else match.group(2) or default_app
            ),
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



def parse_record(record, default_app, component_labels=False):
    log = _parse_record(record, default_app, component_labels)

    if log is None:
        return None

    log["message"] = sanitize_text(
        log["message"],
        redact_network_addresses=False
    )

    for field in ("application", "component", "level"):
        if field in log:
            log[field] = sanitize_text(log[field])

    return log


def is_electron_log(filename):

    path = Path(filename)

    return (
        path.suffix.lower() in {".log", ".txt"}
        and re.match(
            r"^electron(?:[-_.]|$)",
            path.stem,
            re.IGNORECASE
        ) is not None
    )


def group_electron_records(content):

    records = []
    depth = 0

    header = re.compile(
        r"^\d{4}-\d{2}-\d{2}[T ]"
        r"\d{2}:\d{2}:\d{2}"
        r"(?:[.,]\d+)?"
        r"(?:Z|[+-]\d{2}:\d{2})?\s+"
        r"(?:TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL)\b",
        re.IGNORECASE
    )

    for line in content.splitlines():

        text = line.strip()

        if not text:
            continue

        if header.match(text):

            records.append(text)

            depth = max(
                0, text.count("{") - text.count("}")
            )

        elif records and depth > 0:

            records[-1] += "\n" + line.rstrip()

            depth = max(
                0,
                depth + text.count("{") - text.count("}")
            )

        else:

            records.append(text)
            depth = 0

    return records


def continuation_count(request, records):

    if not is_electron_log(request.filename):
        return 0

    return sum(
        record.count("\n")
        for record in records
        if isinstance(record, str)
    )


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

    if extension != ".json":
        content = re.sub(
            r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
            "[REDACTED_PRIVATE_KEY]",
            content
        )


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

        if is_electron_log(request.filename):

            records = group_electron_records(content)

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



def log_level(log):

    level = str(log.get("level") or "").strip().upper()

    if (
        not level
        and log.get("format") == "docker_backend_component"
    ):
        return "Unspecified"

    if level == "WARN":
        level = "WARNING"

    return level if level in {
        "TRACE", "DEBUG", "INFO", "WARNING",
        "ERROR", "CRITICAL", "FATAL"
    } else "Unknown"


def inspect_file_services(request, records):

    services = {}
    unlabelled = 0
    unparsed = 0

    for record in records:

        log = parse_record(
            record,
            "",
            component_labels=is_electron_log(request.filename)
        )

        if not log or not log["message"]:

            unparsed += 1
            continue

        application = str(log["application"]).strip()

        if not application or len(application) > 255:

            unlabelled += 1
            continue

        key = application.casefold()

        if key not in services:

            services[key] = {
                "name": application,
                "records": 0
            }

        services[key]["records"] += 1

    detected = sorted(
        services.values(),
        key=lambda item: item["name"].casefold()
    )

    if len(detected) == 1:

        suggested = detected[0]["name"]
        source = "detected"

    elif len(detected) > 1:

        suggested = ""
        source = "multiple"

    else:

        stem = Path(request.filename).stem

        suggested = re.sub(
            r"[-_.]\d{4}[-_.]\d{2}[-_.]\d{2}$",
            "",
            stem
        ).strip() or stem

        suggested = suggested[:255]
        source = "filename"

    return {
        "filename": sanitize_text(request.filename),
        "detectedApplications": detected[:100],
        "detectedApplicationCount": len(detected),
        "suggestedApplication": sanitize_text(suggested),
        "applicationSource": source,
        "unlabelledRecords": unlabelled,
        "unparsedRecords": unparsed,
        "status": "preview"
    }


def analyse_file(request, owner_id=None):

    records = read_records(request)

    if request.previewOnly:
        return inspect_file_services(request, records)

    selected_app = (
        sanitize_text(request.application.strip())
        if request.serviceOnly
        else None
    )

    if request.serviceOnly and not selected_app:

        raise HTTPException(
            400,
            "Select an application for service-specific analysis."
        )

    default_app = (
        request.application.strip()
        or Path(request.filename).stem
    )[:255]

    detector = analysis_detector()

    candidates = {}

    detected = 0
    not_flagged = 0
    skipped = 0
    excluded = 0
    level_counts = {}

    for record in records:

        log = parse_record(
            record,
            default_app,
            component_labels=is_electron_log(request.filename)
        )

        if (
            not log
            or not log["message"]
            or len(log["message"]) > 2000
            or len(log["application"]) > 255
        ):

            skipped += 1
            continue

        if selected_app is not None:

            if (
                log["application"].strip().casefold()
                != selected_app.casefold()
            ):

                excluded += 1
                continue

            log["application"] = selected_app

        level = log_level(log)
        level_counts[level] = level_counts.get(level, 0) + 1

        log["ownerId"] = owner_id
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
            level_counts[level] -= 1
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
            "title": sanitize_text(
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
        "filename": sanitize_text(request.filename),
        "recordsReceived": len(records),
        "continuationLines": continuation_count(request, records),
        "recordsAnalysed": len(records) - skipped - excluded,
        "excludedOtherServices": excluded,
        "levelCounts": level_counts,
        "selectedApplication": selected_app,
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

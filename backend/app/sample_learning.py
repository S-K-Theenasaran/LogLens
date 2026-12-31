import os
from threading import RLock
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

from database.connection import Base, engine, SessionLocal
from database.models import SampleError


MAX_REFERENCES = 1000

_lock = RLock()
_references = {}


class ReferenceExample(BaseModel):

    title: str = Field(min_length=1, max_length=150)

    application: str = Field(
        min_length=1,
        max_length=255
    )

    message: str = Field(
        min_length=1,
        max_length=2000
    )

    severity: Literal[
        "Low", "Medium", "High", "Critical"
    ]

    note: str = Field(
        default="",
        max_length=1000
    )


class ReferenceBatch(BaseModel):

    source: Literal["manual", "file"] = "manual"

    sourceFilename: str | None = Field(
        default=None,
        max_length=255
    )

    examples: list[ReferenceExample] = Field(
        min_length=1,
        max_length=100
    )


def user_value(user, name):

    if isinstance(user, dict):
        return user.get(name)

    return getattr(user, name, None)


def can_edit_references(user):

    allowed = {
        email.strip().casefold()
        for email in os.getenv(
            "LOGLENS_SAMPLE_EDITOR_EMAILS", ""
        ).split(",")
        if email.strip()
    }

    email = str(
        user_value(user, "email") or ""
    ).casefold()

    return bool(email and email in allowed)


def reference_key(application, message):

    return (
        str(application or "").strip().casefold(),
        " ".join(str(message).casefold().split())
    )


def build_snapshot(rows):

    return {
        (
            row.created_by,
            row.application_key,
            row.normalized_message
        ): {
            "title": row.title,
            "severity": row.severity
        }
        for row in rows
    }


def initialize_references():

    global _references

    with _lock:

        with SessionLocal() as db:

            rows = db.query(SampleError).all()

            _references = build_snapshot(rows)

    return len(_references)


def match_reference(application, clean_message, owner_id=None):
    if owner_id is None:
        return None
    return _references.get(
        (owner_id, *reference_key(application, clean_message))
    )


def serialize_reference(row):

    return {
        "id": f"learned-{row.id}",
        "title": row.title,
        "category": "Learned reference",
        "application": row.application,
        "message": row.message,
        "severity": row.severity,
        "note": row.note,
        "source": row.source,
        "createdAt": row.created_at,
        "status": "Active reference"
    }



def list_references(db, user, application=None):
    query = db.query(SampleError).filter(
        SampleError.created_by == user_value(user, "id")
    )

    if application is not None:
        query = query.filter(
            SampleError.application_key
            == application.strip().casefold()
        )

    rows = query.order_by(
        SampleError.created_at.desc(),
        SampleError.id.desc()
    ).all()

    return [serialize_reference(row) for row in rows]


def list_reference_services(db, user):

    from database.models import RegisteredApplication, Log

    services = {}

    sources = [
        db.query(RegisteredApplication.name)
        .filter(
            RegisteredApplication.owner_id == user_value(user, "id")
        )
        .distinct().all(),

        db.query(SampleError.application)
        .filter(SampleError.created_by == user_value(user, "id"))
        .distinct().all(),
        db.query(Log.application)
        .filter(Log.owner_id == user_value(user, "id"))
        .distinct().all()
    ]

    for rows in sources:

        for (name,) in rows:

            name = str(name or "").strip()

            if name:
                services.setdefault(name.casefold(), name)

    return sorted(services.values(), key=str.casefold)


def save_references(batch, user, db):

    global _references

    from app.local_ai import normalize_message
    from app.privacy import sanitize_text

    if not can_edit_references(user):

        raise HTTPException(
            status_code=403,
            detail="Reference editing is restricted."
        )

    user_id = user_value(user, "id")

    if user_id is None:

        raise HTTPException(
            status_code=403,
            detail="Invalid reference editor account."
        )

    filename = batch.sourceFilename

    if batch.source == "file":

        if (
            not filename
            or "/" in filename
            or "\\" in filename
            or not filename.lower().endswith(
                (".log", ".txt", ".json")
            )
        ):

            raise HTTPException(
                status_code=400,
                detail="Invalid sample filename."
            )

    else:

        filename = None

        if len(batch.examples) != 1:

            raise HTTPException(
                status_code=400,
                detail="Manual entry requires one example."
            )

    with _lock:

        try:

            rows = db.query(SampleError).filter(
                SampleError.created_by == user_id
            ).all()
            existing = {
                (
                    row.application_key,
                    row.normalized_message
                ): row
                for row in rows
            }

            added = 0
            duplicates = 0

            for example in batch.examples:

                title = sanitize_text(example.title.strip())
                application = sanitize_text(example.application.strip())
                message = sanitize_text(example.message.strip(), redact_network_addresses=False)

                clean_message = normalize_message(
                    message,
                    application
                )

                if not title or not application or not clean_message:

                    raise HTTPException(
                        status_code=400,
                        detail="Name, application and log message are required."
                    )

                key = reference_key(
                    application,
                    clean_message
                )

                previous = existing.get(key)

                if previous is not None:

                    if (
                        previous.title != title
                        or previous.severity != example.severity
                    ):

                        raise HTTPException(
                            status_code=409,
                            detail="A matching reference has different labels."
                        )

                    duplicates += 1
                    continue

                if len(existing) >= MAX_REFERENCES:

                    raise HTTPException(
                        status_code=400,
                        detail="Reference library limit reached."
                    )

                row = SampleError(
                    title=title,
                    application=application,
                    application_key=key[0],
                    message=message,
                    normalized_message=key[1],
                    severity=example.severity,
                    note=sanitize_text(example.note.strip(), redact_network_addresses=False),
                    source=batch.source,
                    source_filename=sanitize_text(filename) if filename else None,
                    created_by=user_id
                )

                db.add(row)

                existing[key] = row

                added += 1

            db.flush()

            snapshot = build_snapshot(
                db.query(SampleError).all()
            )

            db.commit()

            # Replace the memory snapshot only
            # after successful database storage.
            _references = snapshot

            return {
                "added": added,
                "duplicates": duplicates,
                "activeReferences": sum(
                    key[0] == user_value(user, "id") for key in _references
                ),
                "learningMode": "reference_matching"
            }

        except Exception:

            db.rollback()
            raise



def delete_reference(reference_id, user, db):

    global _references

    if not can_edit_references(user):
        raise HTTPException(
            status_code=403,
            detail="Reference editing is restricted."
        )

    with _lock:

        try:

            row = db.get(SampleError, reference_id)

            if row is None or row.created_by != user_value(user, "id"):
                raise HTTPException(
                    status_code=404,
                    detail="Learned reference not found."
                )

            db.delete(row)
            db.flush()

            snapshot = build_snapshot(
                db.query(SampleError).all()
            )

            db.commit()

            _references = snapshot

            return {
                "removed": True,
                "activeReferences": sum(
                    key[0] == user_value(user, "id") for key in _references
                )
            }

        except Exception:

            db.rollback()
            raise

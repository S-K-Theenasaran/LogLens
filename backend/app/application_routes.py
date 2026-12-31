from fastapi import Request
import os
import secrets
import hashlib

from fastapi import (
    APIRouter, Depends, HTTPException, Response
)

from pydantic import BaseModel, Field, field_validator

from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from database.connection import get_db, engine, SessionLocal
from database.models import RegisteredApplication, User, utc_now

from app.user_routes import get_current_user
from app.privacy import sanitize_text


router = APIRouter(
    prefix="/api/applications",
    tags=["Application Integration"]
)



def require_management_request(request: Request):

    if request.headers.get("X-LogLens-Management") != "1":
        raise HTTPException(403, "Invalid management request")

    allowed_origins = {
        value.strip()
        for value in os.getenv(
            "LOGLENS_UI_ORIGINS",
            "http://localhost:8080,http://127.0.0.1:8080"
        ).split(",")
    }

    origin = request.headers.get("origin")

    if origin and origin not in allowed_origins:
        raise HTTPException(403, "Origin not allowed")


def initialize_application_registry():

    from sqlalchemy import inspect
    if not inspect(engine).has_table('registered_applications'):
        raise RuntimeError('Run Alembic migrations first')


def authorized_ids():

    return {
        value.strip()
        for value in os.getenv(
            "LOGLENS_APPLICATION_ADMIN_IDS", ""
        ).split(",")
        if value.strip()
    }


def require_application_admin(
    user: User = Depends(get_current_user)
):

    if str(user.id) not in authorized_ids():

        raise HTTPException(
            403,
            "Application management access required."
        )

    return user


def hash_key(key):

    return hashlib.sha256(
        key.encode("utf-8")
    ).hexdigest()


def generate_key(application):

    key = "ll_ing_" + secrets.token_urlsafe(32)

    application.key_digest = hash_key(key)
    application.key_prefix = key[:14]
    application.rotated_at = utc_now()
    application.revoked_at = None

    return key


class ApplicationRequest(BaseModel):

    name: str = Field(
        min_length=1,
        max_length=150
    )

    @field_validator("name")
    @classmethod
    def validate_name(cls, value):

        value = value.strip()

        if (
            not value
            or not value.isprintable()
            or "[" in value
            or "]" in value
        ):
            raise ValueError("Invalid application name")

        if sanitize_text(value) != value:
            raise ValueError(
                "Application names must not contain confidential data"
            )

        return value


def serialize_application(application):

    return {
        "id": application.id,
        "name": application.name,
        "keyPrefix": application.key_prefix,
        "keyActive": bool(
            application.key_digest
            and not application.revoked_at
        ),
        "createdAt": application.created_at,
        "rotatedAt": application.rotated_at,
        "revokedAt": application.revoked_at,
        "lastAcceptedAt": application.last_accepted_at
    }


def get_owned_application(db, user, application_id):

    application = db.scalar(
        select(RegisteredApplication).where(
            RegisteredApplication.id == application_id,
            RegisteredApplication.owner_id == user.id
        )
    )

    if application is None:
        raise HTTPException(404, "Application not found")

    return application


@router.get("")
def list_applications(
    user: User = Depends(require_application_admin),
    db: Session = Depends(get_db)
):

    rows = db.scalars(
        select(RegisteredApplication)
        .where(RegisteredApplication.owner_id == user.id)
        .order_by(RegisteredApplication.id.desc())
    ).all()

    return {
        "items": [
            serialize_application(row)
            for row in rows
        ]
    }


@router.post("", status_code=201, dependencies=[Depends(require_management_request)])
def create_application(
    request: ApplicationRequest,
    response: Response,
    user: User = Depends(require_application_admin),
    db: Session = Depends(get_db)
):

    application = RegisteredApplication(
        name=request.name,
        name_key=request.name.casefold(),
        owner_id=user.id
    )

    key = generate_key(application)

    db.add(application)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()

        existing = db.scalar(
            select(RegisteredApplication.id).where(
                RegisteredApplication.name_key
                == request.name.casefold(),
                RegisteredApplication.owner_id == user.id
            )
        )

        if existing is not None:
            raise HTTPException(
                409,
                "Application already registered"
            )

        raise HTTPException(
            409,
            "Application could not be registered"
        )

    db.refresh(application)

    response.headers["Cache-Control"] = "no-store"

    return {
        "application": serialize_application(application),
        "apiKey": key
    }


@router.post("/{application_id}/rotate", dependencies=[Depends(require_management_request)])
def rotate_key(
    application_id: int,
    response: Response,
    user: User = Depends(require_application_admin),
    db: Session = Depends(get_db)
):

    application = get_owned_application(
        db, user, application_id
    )

    key = generate_key(application)

    db.commit()
    db.refresh(application)

    response.headers["Cache-Control"] = "no-store"

    return {
        "application": serialize_application(application),
        "apiKey": key
    }


@router.post("/{application_id}/revoke", dependencies=[Depends(require_management_request)])
def revoke_key(
    application_id: int,
    user: User = Depends(require_application_admin),
    db: Session = Depends(get_db)
):

    application = get_owned_application(
        db, user, application_id
    )

    application.key_digest = None
    application.revoked_at = utc_now()

    db.commit()
    db.refresh(application)

    return serialize_application(application)


def authenticate_application_key(db, key):

    if not key or not key.startswith("ll_ing_"):
        return None

    if len(key) > 128:
        return None

    application = db.scalar(
        select(RegisteredApplication)
        .join(User, User.id == RegisteredApplication.owner_id)
        .where(
            RegisteredApplication.key_digest == hash_key(key),
            RegisteredApplication.revoked_at.is_(None),
            User.is_active.is_(True)
        )
    )

    if application is None:
        return None

    if str(application.owner_id) not in authorized_ids():
        return None

    return application


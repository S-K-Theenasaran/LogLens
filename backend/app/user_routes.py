import os
from pathlib import Path
from datetime import datetime, timedelta, timezone

import jwt

from typing import Literal

from sqlalchemy.dialects.postgresql import insert

from database.models import UserPreference
from dotenv import load_dotenv
from pwdlib import PasswordHash

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Response,
    Cookie,
)

from pydantic import BaseModel, EmailStr, Field

from sqlalchemy import select, func
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from database.connection import get_db
from database.models import User


# ==========================================
# AUTHENTICATION CONFIGURATION
# ==========================================

ROOT_DIR = Path(__file__).resolve().parents[2]

load_dotenv(ROOT_DIR / ".env")

SECRET_KEY = os.getenv("JWT_SECRET_KEY")

if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise RuntimeError(
        "A valid JWT_SECRET_KEY must be configured."
    )

ALGORITHM = "HS256"

TOKEN_EXPIRY_HOURS = 8

COOKIE_NAME = "loglens_access_token"

COOKIE_SECURE = (
    os.getenv("AUTH_COOKIE_SECURE", "false")
    .lower() == "true"
)

password_hasher = PasswordHash.recommended()

DUMMY_PASSWORD_HASH = password_hasher.hash(
    "loglens-dummy-password"
)


router = APIRouter(
    prefix="/api/users",
    tags=["Users"]
)


# ==========================================
# REQUEST MODELS
# ==========================================

class RegisterRequest(BaseModel):

    full_name: str = Field(
        min_length=2,
        max_length=150
    )

    email: EmailStr

    password: str = Field(
        min_length=12,
        max_length=128
    )


class LoginRequest(BaseModel):

    email: EmailStr

    password: str = Field(
        min_length=1,
        max_length=128
    )


# ==========================================
# USER SERIALIZATION
# ==========================================

def serialize_user(user):

    return {
        "id": user.id,
        "fullName": user.full_name,
        "email": user.email,
        "isActive": user.is_active,
        "createdAt": user.created_at
    }


# ==========================================
# JWT TOKEN CREATION
# ==========================================

def create_access_token(user_id):

    now = datetime.now(timezone.utc)

    payload = {

        "sub": str(user_id),

        "iat": now,

        "exp": now + timedelta(
            hours=TOKEN_EXPIRY_HOURS
        ),

        "iss": "loglens",

        "aud": "loglens-dashboard"

    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )


# ==========================================
# CURRENT AUTHENTICATED USER
# ==========================================

def get_current_user(

    token: str | None = Cookie(
        default=None,
        alias=COOKIE_NAME
    ),

    db: Session = Depends(get_db)

):

    unauthorized = HTTPException(
        status_code=401,
        detail="Authentication required."
    )

    if not token:
        raise unauthorized

    try:

        payload = jwt.decode(

            token,

            SECRET_KEY,

            algorithms=[ALGORITHM],

            issuer="loglens",

            audience="loglens-dashboard",

            options={
                "require": ["sub", "iat", "exp"]
            }

        )

        user_id = int(payload["sub"])

    except (
        jwt.InvalidTokenError,
        ValueError,
        TypeError,
        KeyError
    ):

        raise unauthorized

    user = db.get(User, user_id)

    if user is None or not user.is_active:
        raise unauthorized

    return user


# ==========================================
# REGISTER USER
# ==========================================

@router.post("/register", status_code=201)
def register_user(

    request: RegisterRequest,

    db: Session = Depends(get_db)

):

    full_name = request.full_name.strip()

    email = str(request.email).strip().lower()

    if len(full_name) < 2:

        raise HTTPException(
            status_code=400,
            detail="Please enter a valid full name."
        )

    existing_user = db.scalar(

        select(User).where(
            func.lower(User.email) == email
        )

    )

    if existing_user:

        raise HTTPException(
            status_code=409,
            detail="Email address is already registered."
        )

    user = User(

        full_name=full_name,

        email=email,

        password_hash=password_hasher.hash(
            request.password
        ),

        is_active=True,

        created_at=datetime.now(
            timezone.utc
        ).isoformat()

    )

    try:

        db.add(user)

        db.commit()

        db.refresh(user)

    except IntegrityError:

        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Unable to register this email address."
        )

    return {

        "message": "Account created successfully.",

        "user": serialize_user(user)

    }


# ==========================================
# USER LOGIN
# ==========================================

@router.post("/login")
def login_user(

    request: LoginRequest,

    response: Response,

    db: Session = Depends(get_db)

):

    email = str(request.email).strip().lower()

    user = db.scalar(

        select(User).where(
            func.lower(User.email) == email
        )

    )

    password_hash = (
        user.password_hash
        if user
        else DUMMY_PASSWORD_HASH
    )

    try:

        valid_password = password_hasher.verify(
            request.password,
            password_hash
        )

    except Exception:

        valid_password = False

    if (
        user is None
        or not valid_password
        or not user.is_active
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid email or password."
        )

    token = create_access_token(user.id)

    response.set_cookie(

        key=COOKIE_NAME,

        value=token,

        httponly=True,

        secure=COOKIE_SECURE,

        samesite="lax",

        max_age=TOKEN_EXPIRY_HOURS * 3600,

        path="/"

    )

    return {

        "message": "Login successful.",

        "user": serialize_user(user)

    }


# ==========================================
# GET CURRENT USER PROFILE
# ==========================================

@router.get("/me")
def get_user_profile(

    user: User = Depends(get_current_user)

):

    return serialize_user(user)


# ==========================================
# USER LOGOUT
# ==========================================

@router.post("/logout")
def logout_user(response: Response):

    response.delete_cookie(

        key=COOKIE_NAME,

        path="/",

        httponly=True,

        secure=COOKIE_SECURE,

        samesite="lax"

    )

    return {
        "message": "Logged out successfully."
    }
# ==========================================
# USER NOTIFICATION PREFERENCES
# ==========================================

SEVERITY_LEVELS = [
    "critical",
    "high",
    "medium",
    "low"
]


class PreferenceRequest(BaseModel):

    notificationLevels: list[
        Literal["critical", "high", "medium", "low"]
    ] = Field(max_length=4)


def serialize_preferences(preference):

    if preference is None:

        return {
            "notificationLevels": SEVERITY_LEVELS.copy(),
            "updatedAt": None
        }

    enabled_levels = [

        level

        for level in SEVERITY_LEVELS

        if getattr(preference, f"{level}_enabled")

    ]

    return {

        "notificationLevels": enabled_levels,

        "updatedAt": preference.updated_at

    }


# ==========================================
# RETRIEVE CURRENT USER PREFERENCES
# ==========================================

@router.get("/preferences")
def get_user_preferences(

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db)

):

    preference = db.get(
        UserPreference,
        user.id
    )

    return serialize_preferences(preference)


# ==========================================
# SAVE CURRENT USER PREFERENCES
# ==========================================

@router.post("/preferences")
def save_user_preferences(

    request: PreferenceRequest,

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db)

):

    selected = set(
        request.notificationLevels
    )

    values = {

        "critical_enabled": "critical" in selected,

        "high_enabled": "high" in selected,

        "medium_enabled": "medium" in selected,

        "low_enabled": "low" in selected,

        "updated_at": datetime.now(
            timezone.utc
        ).isoformat()

    }

    statement = insert(
        UserPreference
    ).values(

        user_id=user.id,

        **values

    )

    statement = statement.on_conflict_do_update(

        index_elements=["user_id"],

        set_=values

    )

    db.execute(statement)

    db.commit()

    preference = db.get(
        UserPreference,
        user.id
    )

    return serialize_preferences(preference)
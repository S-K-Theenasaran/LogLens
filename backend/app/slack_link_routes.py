import os
import time
import hmac
import hashlib
import secrets

from pathlib import Path

from dotenv import dotenv_values

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
)

from pydantic import BaseModel, Field

from sqlalchemy import (
    update,
    delete,
    select,
    case,
    and_,
    or_,
)

from sqlalchemy.dialects.postgresql import insert

from sqlalchemy.exc import IntegrityError

from sqlalchemy.orm import Session

from slack_sdk import WebClient

from app.user_routes import get_current_user

from app.slack_routes import (
    serialize_slack_preferences,
)

from database.connection import get_db

from database.models import (
    User,
    SlackPreference,
    SlackLinkChallenge,
    SlackLinkRateLimit,
)


router = APIRouter(
    prefix="/api/slack/link",
    tags=["Slack Account Linking"],
)


ROOT_DIR = Path(__file__).resolve().parents[2]

CONFIG = dotenv_values(
    ROOT_DIR / ".env"
)


CODE_VALIDITY = 600

MAX_ATTEMPTS = 5

RESEND_COOLDOWN = 60

RATE_WINDOW = 3600

MAX_REQUESTS_PER_WINDOW = 5


# ==========================================
# CONFIGURATION
# ==========================================

def get_config(name):

    return os.getenv(name) or CONFIG.get(name)


def get_slack_configuration():

    enabled = str(
        get_config("SLACK_ENABLED")
    ).lower() == "true"

    token = get_config("SLACK_BOT_TOKEN")

    team_id = get_config("SLACK_TEAM_ID")

    secret = get_config("SLACK_LINK_SECRET")

    if (
        not enabled
        or not token
        or not team_id
        or not secret
        or len(secret) < 32
    ):

        raise HTTPException(
            status_code=503,
            detail="Slack integration is unavailable.",
        )

    return token, team_id, secret


# ==========================================
# REQUEST MODELS
# ==========================================

class StartLinkRequest(BaseModel):

    slackUserId: str = Field(
        min_length=5,
        max_length=100,
        pattern=r"^[UW][A-Z0-9]+$",
    )


class VerifyLinkRequest(BaseModel):

    challengeId: str = Field(
        min_length=32,
        max_length=64,
    )

    code: str = Field(
        pattern=r"^[0-9]{8}$",
    )


# ==========================================
# SECURE CODE HASHING
# ==========================================

def create_code_digest(
    secret,
    user_id,
    team_id,
    slack_user_id,
    challenge_id,
    code,
):

    payload = (
        f"{user_id}:"
        f"{team_id}:"
        f"{slack_user_id}:"
        f"{challenge_id}:"
        f"{code}"
    )

    return hmac.new(
        secret.encode(),
        payload.encode(),
        hashlib.sha256,
    ).hexdigest()


# ==========================================
# PERSISTENT RATE LIMITING
# ==========================================

def reserve_request(db, key, now):

    expired = (
        SlackLinkRateLimit.window_started_at
        <= now - RATE_WINDOW
    )

    statement = insert(
        SlackLinkRateLimit
    ).values(
        key=key,
        window_started_at=now,
        last_requested_at=now,
        request_count=1,
    )

    statement = statement.on_conflict_do_update(

        index_elements=["key"],

        set_={

            "window_started_at": case(
                (expired, now),
                else_=(
                    SlackLinkRateLimit
                    .window_started_at
                ),
            ),

            "last_requested_at": now,

            "request_count": case(
                (expired, 1),
                else_=(
                    SlackLinkRateLimit.request_count
                    + 1
                ),
            ),

        },

        where=and_(

            SlackLinkRateLimit.last_requested_at
            <= now - RESEND_COOLDOWN,

            or_(

                expired,

                SlackLinkRateLimit.request_count
                < MAX_REQUESTS_PER_WINDOW,

            ),

        ),

    )

    result = db.execute(statement)

    return result.rowcount == 1


# ==========================================
# START ACCOUNT LINKING
# ==========================================

@router.post("/start")
def start_slack_link(

    request: StartLinkRequest,

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db),

):

    token, team_id, secret = (
        get_slack_configuration()
    )

    user_id = user.id

    slack_user_id = request.slackUserId

    now = int(time.time())


    # Limit requests per LogLens account.

    if not reserve_request(
        db,
        f"user:{user_id}",
        now,
    ):

        db.rollback()

        raise HTTPException(
            status_code=429,
            detail=(
                "Too many verification requests. "
                "Please try again later."
            ),
        )


    # Limit requests per Slack recipient.

    if not reserve_request(
        db,
        f"recipient:{team_id}:{slack_user_id}",
        now,
    ):

        db.rollback()

        raise HTTPException(
            status_code=429,
            detail=(
                "Too many verification requests. "
                "Please try again later."
            ),
        )


    preference = db.get(
        SlackPreference,
        user_id,
    )

    if preference and preference.slack_user_id:

        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Your Slack account is already linked.",
        )


    existing_link = db.execute(

        select(SlackPreference.user_id)

        .where(

            SlackPreference.slack_team_id == team_id,

            SlackPreference.slack_user_id
            == slack_user_id,

        )

    ).scalar_one_or_none()


    if existing_link is not None:

        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Unable to link this Slack account.",
        )


    # Generate an eight-digit verification code.

    code = f"{secrets.randbelow(100000000):08d}"

    challenge_id = secrets.token_hex(24)

    expires_at = now + CODE_VALIDITY


    digest = create_code_digest(
        secret,
        user_id,
        team_id,
        slack_user_id,
        challenge_id,
        code,
    )


    values = {

        "slack_user_id": slack_user_id,

        "slack_team_id": team_id,

        "challenge_id": challenge_id,

        "code_digest": digest,

        "created_at": now,

        "expires_at": expires_at,

        "attempts": 0,

        "delivered": False,

    }


    statement = insert(
        SlackLinkChallenge
    ).values(

        user_id=user_id,

        **values,

    )

    statement = statement.on_conflict_do_update(

        index_elements=["user_id"],

        set_=values,

    )

    db.execute(statement)

    # Release the database transaction before
    # communicating with Slack.

    db.commit()


    # ======================================
    # SEND VERIFICATION MESSAGE
    # ======================================

    try:

        client = WebClient(
            token=token,
            timeout=10,
            retry_handlers=[],
        )

        authentication = client.auth_test()

        if authentication["team_id"] != team_id:

            raise RuntimeError(
                "Slack workspace mismatch"
            )


        conversation = client.conversations_open(
            users=slack_user_id,
        )

        client.chat_postMessage(

            channel=conversation["channel"]["id"],

            text=(

                ":lock: *LogLens Account Verification*\n\n"

                f"Your verification code is: *{code}*\n\n"

                "This code expires in 10 minutes.\n"

                "Enter it only in the LogLens account "
                "where you requested verification.\n\n"

                "Do not share this code with anyone. "
                "If you did not request this, ignore "
                "this message."

            ),

        )

    except Exception:

        # Never return Slack credentials or
        # verification codes in error responses.

        raise HTTPException(
            status_code=502,
            detail=(
                "Unable to deliver the verification "
                "message through Slack."
            ),
        )


    # Mark this particular challenge as delivered.

    result = db.execute(

        update(SlackLinkChallenge)

        .where(

            SlackLinkChallenge.user_id == user_id,

            SlackLinkChallenge.challenge_id
            == challenge_id,

            SlackLinkChallenge.expires_at
            > int(time.time()),

        )

        .values(delivered=True)

    )

    db.commit()


    if result.rowcount != 1:

        raise HTTPException(
            status_code=409,
            detail="Verification request is no longer valid.",
        )


    return {

        "status": "verification_required",

        "challengeId": challenge_id,

        "expiresAt": expires_at,

        "expiresIn": max(
            0,
            expires_at - int(time.time()),
        ),

        "resendAfter": RESEND_COOLDOWN,

    }


# ==========================================
# VERIFY SLACK ACCOUNT OWNERSHIP
# ==========================================

@router.post("/verify")
def verify_slack_link(

    request: VerifyLinkRequest,

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db),

):

    _, team_id, secret = (
        get_slack_configuration()
    )

    user_id = user.id

    now = int(time.time())


    # Atomically reserve one verification attempt.
    # This also prevents concurrent attempts from
    # bypassing the maximum attempt limit.

    challenge = db.execute(

        update(SlackLinkChallenge)

        .where(

            SlackLinkChallenge.user_id == user_id,

            SlackLinkChallenge.challenge_id
            == request.challengeId,

            SlackLinkChallenge.slack_team_id
            == team_id,

            SlackLinkChallenge.delivered.is_(True),

            SlackLinkChallenge.expires_at > now,

            SlackLinkChallenge.attempts
            < MAX_ATTEMPTS,

        )

        .values(

            attempts=(
                SlackLinkChallenge.attempts + 1
            ),

        )

        .returning(

            SlackLinkChallenge.slack_user_id,

            SlackLinkChallenge.slack_team_id,

            SlackLinkChallenge.challenge_id,

            SlackLinkChallenge.code_digest,

        )

    ).one_or_none()


    if challenge is None:

        db.rollback()

        raise HTTPException(
            status_code=400,
            detail=(
                "Verification expired or the "
                "attempt limit was reached."
            ),
        )


    expected_digest = create_code_digest(

        secret,

        user_id,

        challenge.slack_team_id,

        challenge.slack_user_id,

        challenge.challenge_id,

        request.code,

    )


    if not hmac.compare_digest(

        expected_digest,

        challenge.code_digest,

    ):

        # Persist failed verification attempts.

        db.commit()

        raise HTTPException(
            status_code=400,
            detail="Incorrect verification code.",
        )


    # ======================================
    # SAVE VERIFIED SLACK ACCOUNT
    # ======================================

    values = {

        "slack_user_id":
            challenge.slack_user_id,

        "slack_team_id":
            challenge.slack_team_id,

        # Linking does not automatically opt
        # the user into external notifications.

        "slack_enabled": False,

    }


    statement = insert(
        SlackPreference
    ).values(

        user_id=user_id,

        **values,

    )


    statement = statement.on_conflict_do_update(

        index_elements=["user_id"],

        set_=values,

        where=and_(

            SlackPreference.slack_user_id.is_(None),

            SlackPreference.slack_team_id.is_(None),

        ),

    )


    try:

        result = db.execute(statement)

        if result.rowcount != 1:

            db.rollback()

            raise HTTPException(
                status_code=409,
                detail="Your Slack account is already linked.",
            )


        # Consume the challenge after verification.
        # A successful code cannot be reused.

        db.execute(

            delete(SlackLinkChallenge)

            .where(

                SlackLinkChallenge.user_id == user_id,

                SlackLinkChallenge.challenge_id
                == request.challengeId,

            )

        )

        db.commit()

    except IntegrityError:

        db.rollback()

        raise HTTPException(
            status_code=409,
            detail="Unable to link this Slack account.",
        )


    preference = db.get(
        SlackPreference,
        user_id,
    )


    return {

        "status": "linked",

        "message": "Slack account linked successfully.",

        "preferences": serialize_slack_preferences(
            preference
        ),

    }
# ==========================================
# UNLINK SLACK ACCOUNT
# ==========================================

@router.post("/unlink")
def unlink_slack_account(

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db),

):

    user_id = user.id

    # Remove outstanding verification challenges.

    db.execute(

        delete(SlackLinkChallenge)

        .where(
            SlackLinkChallenge.user_id == user_id
        )

    )

    # Disable delivery and remove the linked account.

    db.execute(

        update(SlackPreference)

        .where(
            SlackPreference.user_id == user_id
        )

        .values(

            slack_enabled=False,

            slack_user_id=None,

            slack_team_id=None,

        )

    )

    db.commit()

    preference = db.get(
        SlackPreference,
        user_id,
    )

    return {

        "status": "unlinked",

        "message": "Slack account disconnected successfully.",

        "preferences": serialize_slack_preferences(
            preference
        ),

    }
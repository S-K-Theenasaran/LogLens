from typing import Literal

from fastapi import APIRouter, Depends, HTTPException

from pydantic import BaseModel, Field

from sqlalchemy import update

from sqlalchemy.dialects.postgresql import insert

from sqlalchemy.orm import Session

from app.user_routes import get_current_user

from database.connection import get_db

from database.models import User, SlackPreference


router = APIRouter(
    prefix="/api/slack",
    tags=["Slack"],
)


SEVERITY_LEVELS = [
    "critical",
    "high",
    "medium",
    "low",
]


# ==========================================
# REQUEST MODEL
# ==========================================

class SlackPreferenceRequest(BaseModel):

    slackEnabled: bool

    notificationLevels: list[
        Literal[
            "critical",
            "high",
            "medium",
            "low",
        ]
    ] = Field(max_length=4)


# ==========================================
# SERIALIZE SLACK PREFERENCES
# ==========================================

def serialize_slack_preferences(preference):

    if preference is None:

        return {
            "linked": False,
            "slackEnabled": False,
            "slackUserId": None,
            "slackTeamId": None,
            "notificationLevels": [
                "critical",
                "high",
            ],
        }


    selected_levels = [

        severity

        for severity in SEVERITY_LEVELS

        if getattr(
            preference,
            f"{severity}_enabled",
        )

    ]


    return {

        "linked": bool(
            preference.slack_user_id
            and preference.slack_team_id
        ),

        "slackEnabled":
            preference.slack_enabled,

        "slackUserId":
            preference.slack_user_id,

        "slackTeamId":
            preference.slack_team_id,

        "notificationLevels":
            selected_levels,

    }


# ==========================================
# GET SLACK PREFERENCES
# ==========================================

@router.get("/preferences")
def get_slack_preferences(

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db),

):

    preference = db.get(
        SlackPreference,
        user.id,
    )

    return serialize_slack_preferences(
        preference
    )


# ==========================================
# SAVE SLACK PREFERENCES
# ==========================================

@router.post("/preferences")
def save_slack_preferences(

    request: SlackPreferenceRequest,

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db),

):

    selected_levels = set(
        request.notificationLevels
    )


    values = {

        "slack_enabled":
            request.slackEnabled,

        "critical_enabled":
            "critical" in selected_levels,

        "high_enabled":
            "high" in selected_levels,

        "medium_enabled":
            "medium" in selected_levels,

        "low_enabled":
            "low" in selected_levels,

    }


    # Delivery can only be enabled after
    # the Slack account has been linked.

    if request.slackEnabled:

        result = db.execute(

            update(SlackPreference)

            .where(

                SlackPreference.user_id == user.id,

                SlackPreference.slack_user_id
                .is_not(None),

                SlackPreference.slack_team_id
                .is_not(None),

            )

            .values(**values)

        )


        if result.rowcount == 0:

            db.rollback()

            raise HTTPException(

                status_code=409,

                detail=(
                    "Link your Slack account before "
                    "enabling Slack notifications."
                ),

            )


    else:

        # Preferences can be saved even
        # before linking a Slack account.

        statement = insert(
            SlackPreference
        ).values(

            user_id=user.id,

            **values,

        )


        statement = statement.on_conflict_do_update(

            index_elements=["user_id"],

            set_=values,

        )


        db.execute(statement)


    db.commit()


    preference = db.get(
        SlackPreference,
        user.id,
    )


    return serialize_slack_preferences(
        preference
    )
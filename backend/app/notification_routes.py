from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.user_routes import get_current_user
from app.customer_scope import owned_incidents

from database.connection import get_db
from database.models import User, Notification, Incident


router = APIRouter(
    prefix="/api/notifications",
    tags=["Notifications"]
)


# ==========================================
# REQUEST MODELS
# ==========================================

class ReadNotificationRequest(BaseModel):

    incidentId: str = Field(
        min_length=1,
        max_length=150
    )


class ReadNotificationsRequest(BaseModel):

    incidentIds: list[str] = Field(
        max_length=500
    )


# ==========================================
# RETRIEVE UNREAD NOTIFICATIONS
# ==========================================

@router.get("/unread")
def get_unread_notifications(

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db)

):

    rows = db.execute(

        select(
            Notification,
            Incident.severity
        )

        .join(
            Incident,
            Notification.incident_id == Incident.id
        )

        .where(
            Notification.user_id == user.id,
            owned_incidents(user.id),
            Notification.is_read.is_(False)
        )

        .order_by(
            Notification.created_at.desc(),
            Notification.id.desc()
        )

    ).all()

    items = [

        {
            "id": notification.id,

            "incidentId": notification.incident_id,

            "severity": severity,

            "createdAt": notification.created_at,

            "isRead": notification.is_read
        }

        for notification, severity in rows

    ]

    return {

        "items": items,

        "unreadCount": len(items)

    }


# ==========================================
# MARK A SINGLE NOTIFICATION AS READ
# ==========================================

@router.post("/read")
def mark_notification_as_read(

    request: ReadNotificationRequest,

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db)

):

    result = db.execute(

        update(Notification)

        .where(

            Notification.user_id == user.id,
            Notification.incident_id.in_(
                select(Incident.id).where(owned_incidents(user.id))
            ),
            Notification.incident_id ==
                request.incidentId,

            Notification.is_read.is_(False)

        )

        .values(

            is_read=True,

            read_at=datetime.now(
                timezone.utc
            ).isoformat()

        )

    )

    db.commit()

    return {

        "status": "success",

        "updatedCount": result.rowcount

    }


# ==========================================
# MARK MULTIPLE NOTIFICATIONS AS READ
# ==========================================

@router.post("/read-multiple")
def mark_notifications_as_read(

    request: ReadNotificationsRequest,

    user: User = Depends(get_current_user),

    db: Session = Depends(get_db)

):

    incident_ids = list(
        set(request.incidentIds)
    )

    if not incident_ids:

        return {
            "status": "success",
            "updatedCount": 0
        }

    result = db.execute(

        update(Notification)

        .where(

            Notification.user_id == user.id,
            Notification.incident_id.in_(
                select(Incident.id).where(owned_incidents(user.id))
            ),
            Notification.incident_id.in_(
                incident_ids
            ),

            Notification.is_read.is_(False)

        )

        .values(

            is_read=True,

            read_at=datetime.now(
                timezone.utc
            ).isoformat()

        )

    )

    db.commit()

    return {

        "status": "success",

        "updatedCount": result.rowcount

    }
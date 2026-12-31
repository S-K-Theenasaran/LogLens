"""Access predicates shared by customer-facing reads and notification handling."""
from sqlalchemy import select

from database.models import Incident, Log


def owned_logs(user_id):
    if user_id is None:
        raise ValueError("Customer identity is required")
    return Log.owner_id == user_id


def owned_incidents(user_id):
    return Incident.log_id.in_(select(Log.id).where(owned_logs(user_id)).correlate(None))

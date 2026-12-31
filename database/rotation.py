import asyncio
import logging

from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from database.connection import engine


logger = logging.getLogger("loglens.rotation")




POSTGRES_REFERENCE_GUARD = """
AND NOT EXISTS (
    SELECT 1
    FROM investigations
    CROSS JOIN LATERAL jsonb_array_elements(
        COALESCE(
            NULLIF(
                CAST(investigations.related_logs AS jsonb),
                CAST('null' AS jsonb)
            ),
            CAST('[]' AS jsonb)
        )
    ) AS reference(value)
    WHERE reference.value ->> 'logId'
        = CAST(logs.id AS text)
)
"""

POSTGRES_WINDOW_GUARD = """
AND CAST(logs.received_at AS timestamptz)
    >= CAST(error_log.received_at AS timestamptz)
       - INTERVAL '6 minutes'
AND CAST(logs.received_at AS timestamptz)
    <= CAST(error_log.received_at AS timestamptz)
"""


def rotate_logs():

    local_now = datetime.now().astimezone()

    # Allow investigations near midnight to finish.
    effective_date = local_now - timedelta(minutes=30)

    midnight = effective_date.replace(
        hour=0,
        minute=0,
        second=0,
        microsecond=0
    )

    cutoff = midnight.astimezone(
        timezone.utc
    ).isoformat()

    logger.info(
        "LOG ROTATION STARTED | Cutoff: %s",
        cutoff
    )

    with engine.begin() as connection:

        # Count old normal logs before rotation.
        eligible = connection.execute(
            text("""
                SELECT COUNT(*)
                FROM logs
                WHERE is_error IS FALSE
                AND received_at < :cutoff
            """),
            {"cutoff": cutoff}
        ).scalar_one()

        # Delete old normal logs while protecting
        # error records and investigation evidence.
        result = connection.execute(
            text(f"""
                DELETE FROM logs

                WHERE is_error IS FALSE

                AND received_at < :cutoff

                AND NOT EXISTS (
                    SELECT 1
                    FROM incidents
                    WHERE incidents.log_id = logs.id
                )

                {POSTGRES_REFERENCE_GUARD}

                AND NOT EXISTS (
                    SELECT 1

                    FROM incidents AS pending

                    JOIN logs AS error_log
                    ON error_log.id = pending.log_id

                    WHERE pending.status = 'investigating'

                    AND error_log.application = logs.application
                    AND error_log.owner_id IS NOT DISTINCT FROM logs.owner_id
                    AND error_log.registered_application_id IS NOT DISTINCT FROM logs.registered_application_id

                    {POSTGRES_WINDOW_GUARD}
                )
            """),
            {"cutoff": cutoff}
        )

        deleted = result.rowcount

        remaining_normal = connection.execute(
            text("""
                SELECT COUNT(*)
                FROM logs
                WHERE is_error IS FALSE
            """)
        ).scalar_one()

        remaining_errors = connection.execute(
            text("""
                SELECT COUNT(*)
                FROM logs
                WHERE is_error IS TRUE
            """)
        ).scalar_one()

    logger.info(
        "LOG ROTATION COMPLETED | Removed %s normal logs",
        deleted
    )

    logger.info(
        "ROTATION SUMMARY | Old normal logs: %s | "
        "Protected old logs: %s | "
        "Remaining normal logs: %s | "
        "Retained errors: %s",
        eligible,
        eligible - deleted,
        remaining_normal,
        remaining_errors
    )

    return deleted


async def run_daily_rotation():

    while True:

        try:

            await asyncio.to_thread(
                rotate_logs
            )

            now = datetime.now().astimezone()

            next_rotation = now.replace(
                hour=0,
                minute=30,
                second=0,
                microsecond=0
            )

            if now >= next_rotation:

                next_rotation += timedelta(days=1)

            delay = (
                next_rotation - now
            ).total_seconds()

            logger.info(
                "NEXT LOG ROTATION | %s",
                next_rotation.isoformat()
            )

            await asyncio.sleep(delay)

        except asyncio.CancelledError:

            raise

        except Exception:

            logger.exception(
                "Daily log rotation failed"
            )

            await asyncio.sleep(60)
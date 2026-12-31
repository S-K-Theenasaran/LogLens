import asyncio
import logging
import time

import jwt
from app.history_routes import router as history_router
from app.user_routes import router as user_router
from app.notification_routes import router as notification_router
from app.slack_link_routes import router as slack_link_router

from contextlib import asynccontextmanager
from app.slack_routes import router as slack_router
from fastapi import FastAPI, Cookie, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

from app.ingestion_routes import router as ingestion_router

from app.user_routes import (
    router as user_router,
    get_current_user,
    COOKIE_NAME,
    SECRET_KEY,
    ALGORITHM
)

from app.history_routes import router as history_router
from app.event_stream import event_stream
from app.local_ai import LocalErrorDetector
from app.sample_learning import initialize_references
from app.ai_investigator import AIInvestigator
from app.rabbitmq_consumer import consume_logs

from app.application_routes import (
    router as application_router,
    initialize_application_registry
)
from app.activity_monitor import monitor_activity

from database.connection import SessionLocal
from database.rotation import run_daily_rotation
from database.repository import recover_interrupted_investigations


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)


services = {
    "rabbitmq": "disconnected",
    "localAI": "unavailable",
    "aiAPI": "disconnected"
}


SESSION_CHECK_INTERVAL = 15


# ==========================================
# APPLICATION LIFESPAN
# ==========================================

@asynccontextmanager
async def lifespan(app: FastAPI):

    await asyncio.to_thread(
        initialize_application_registry
    )

    reference_count = await asyncio.to_thread(
        initialize_references
    )

    logging.info(
        "Loaded %s learned error references",
        reference_count
    )


    interrupted = await asyncio.to_thread(
        recover_interrupted_investigations
    )

    logging.info(
        "INVESTIGATION RECOVERY | Resolved %s interrupted investigations",
        interrupted
    )

    # Initialize local AI.

    detector = LocalErrorDetector()

    services["localAI"] = "ready"

    logging.info(
        "Local AI error detector initialized"
    )

    # Initialize external AI investigation.

    investigator = AIInvestigator(services)

    logging.info(
        "AI investigation engine initialized"
    )

    # Start real-time RabbitMQ ingestion.

    consumer_task = asyncio.create_task(
        consume_logs(
            services,
            detector,
            investigator
        )
    )

    # Start daily log rotation.

    rotation_task = asyncio.create_task(
        run_daily_rotation()
    )

    logging.info(
        "Daily log rotation initialized"
    )

    activity_task = asyncio.create_task(
        monitor_activity()
    )

    try:

        yield

    finally:

        consumer_task.cancel()
        rotation_task.cancel()
        activity_task.cancel()

        try:

            await asyncio.gather(
                consumer_task,
                rotation_task,
                activity_task,
                return_exceptions=True
            )

        finally:

            await investigator.close()

            interrupted = await asyncio.to_thread(
                recover_interrupted_investigations
            )

            logging.info(
                "INVESTIGATION SHUTDOWN | Resolved %s unfinished investigations",
                interrupted
            )

            services["localAI"] = "unavailable"
            services["aiAPI"] = "disconnected"

            logging.info(
                "LogLens backend shutting down"
            )


# ==========================================
# INITIALIZE FASTAPI
# ==========================================

app = FastAPI(
    title="LogLens V2 API",
    version="2.0.0",
    description="Real-time log monitoring and AI investigation",
    lifespan=lifespan
)

app.include_router(application_router)


# ==========================================
# CORS CONFIGURATION
# ==========================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["*"]
)


# ==========================================
# REGISTER API ROUTERS
# ==========================================

app.include_router(history_router)
app.include_router(user_router)
app.include_router(ingestion_router)
app.include_router(notification_router)
app.include_router(slack_router)
app.include_router(slack_link_router)

# ==========================================
# VALIDATE REAL-TIME USER SESSION
# ==========================================

def validate_stream_session(token):

    # Use a short-lived database session.
    # Never keep a database session open
    # for the lifetime of an SSE connection.

    with SessionLocal() as db:

        user = get_current_user(
            token=token,
            db=db
        )
        user_id = user.id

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

        return float(payload["exp"]), user_id

    except (
        jwt.InvalidTokenError,
        ValueError,
        TypeError,
        KeyError
    ):

        raise HTTPException(
            status_code=401,
            detail="Authentication required."
        )


# ==========================================
# AUTHENTICATED REAL-TIME EVENT STREAM
# ==========================================

async def authenticated_event_stream(
    token,
    expires_at,
    user_id,
):

    initial_event = {
        "type": "status.updated",
        "data": services.copy()
    }

    stream = event_stream.subscribe(
        initial_event, user_id
    )

    next_session_check = (
        time.monotonic()
        + SESSION_CHECK_INTERVAL
    )

    try:

        while True:

            remaining = expires_at - time.time()

            if remaining <= 0:

                break

            try:

                event = await asyncio.wait_for(
                    anext(stream),
                    timeout=remaining
                )

            except (
                StopAsyncIteration,
                asyncio.TimeoutError
            ):

                break

            # Revalidate the user's session periodically.

            if time.monotonic() >= next_session_check:

                try:

                    _, validated_user = await asyncio.to_thread(
                        validate_stream_session,
                        token
                    )
                    if validated_user != user_id:
                        break

                except HTTPException:

                    break

                next_session_check = (
                    time.monotonic()
                    + SESSION_CHECK_INTERVAL
                )

            # Do not deliver events after token expiry.

            if time.time() >= expires_at:

                break

            yield event

    finally:

        await stream.aclose()


# ==========================================
# ROOT ENDPOINT
# ==========================================

@app.get("/")
async def root():

    return {
        "application": "LogLens V2",
        "version": "2.0.0",
        "status": "running"
    }


# ==========================================
# PUBLIC HEALTH CHECK
# ==========================================

@app.get("/api/health")
async def health():

    return {
        "backend": "connected",
        **services
    }


# ==========================================
# PROTECTED REAL-TIME SSE ENDPOINT
# ==========================================

@app.get("/api/events")
async def events(

    token: str | None = Cookie(
        default=None,
        alias=COOKIE_NAME
    )

):

    expires_at, user_id = await asyncio.to_thread(
        validate_stream_session,
        token
    )

    return StreamingResponse(

        authenticated_event_stream(
            token,
            expires_at,
            user_id,
        ),

        media_type="text/event-stream",

        headers={
            "Cache-Control": "no-cache, no-store",
            "X-Accel-Buffering": "no"
        }

    )
"""Run inside the rebuilt backend image, BEFORE upgrading the live database.

Creates a randomly named, temporary PostgreSQL database; no test data is
written to the staging database. Uses the actual customer API routes through
an in-process HTTP test client, and a simulated broker delivery (no network
publication, no external AI/Slack). Runs both Alembic migrations and checks
that old rows remain present but unassigned. Requires CREATE DATABASE rights.
"""
import asyncio
import os
import secrets
import time
from datetime import datetime, timezone
from uuid import uuid4
from unittest.mock import patch

from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError


def require(condition, label):
    if not condition:
        raise AssertionError(label)
    print("PASS |", label, flush=True)


def check_status(response, code, label):
    require(response.status_code == code, f"{label} | HTTP {response.status_code}")
    return response.json()


def run_tests():
    from alembic import command
    from alembic.config import Config
    from database.connection import engine, SessionLocal
    from database.models import (
        Log, Incident, Notification, SlackPreference, SlackDelivery,
        RegisteredApplication, TENANT_ACTIVITY_WINDOWS,
    )
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.application_routes import router as application_router
    from app.user_routes import router as user_router
    from app.history_routes import router as history_router
    from app.notification_routes import router as notification_router
    from app.ingestion_routes import router as ingestion_router
    from app import rabbitmq_consumer, activity_monitor
    from app.event_stream import EventStream
    from app.sample_learning import match_reference
    from app.slack_worker import get_delivery
    from database.repository import resolve_log_owner, save_log

    # Apply original schema, seed ambiguous pre-upgrade history, then upgrade.
    cfg = Config("/app/alembic.ini")
    command.upgrade(cfg, "31f5abc40410")
    now = datetime.now(timezone.utc).isoformat()
    with engine.begin() as c:
        c.execute(text("""
            INSERT INTO logs (id, timestamp, received_at, application, level,
                message, raw_log, is_error, severity)
            VALUES ('legacy-test', :now, :now, 'Shared Service', 'ERROR',
                    'legacy confidential marker', 'legacy confidential marker', true, 'High')
        """), {"now": now})
        c.execute(text("""
            INSERT INTO incidents (id, log_id, title, severity, status, created_at, updated_at)
            VALUES ('legacy-incident', 'legacy-test', 'Legacy incident', 'High', 'failed', :now, :now)
        """), {"now": now})
    command.upgrade(cfg, "head")
    command.check(cfg)
    with SessionLocal() as db:
        legacy = db.get(Log, "legacy-test")
        require(legacy is not None and legacy.owner_id is None and
                legacy.registered_application_id is None, "Existing legacy log preserved and unassigned")
        require(db.get(Incident, "legacy-incident") is not None, "Existing incident preserved")

    app = FastAPI()
    for router in (user_router, application_router, ingestion_router, history_router, notification_router):
        app.include_router(router)
    a, b = TestClient(app), TestClient(app)
    password = "local-isolation-test-" + secrets.token_hex(8)
    email_a = "isolation-a@example.com"
    email_b = "isolation-b@example.com"

    def create_user(client, email):
        account = check_status(client.post("/api/users/register", json={
            "full_name": "Isolation test", "email": email, "password": password,
        }), 201, "Register disposable user")["user"]
        check_status(client.post("/api/users/login", json={
            "email": email, "password": password,
        }), 200, "Authenticate disposable user")
        return account["id"]

    uid_a = create_user(a, email_a)
    uid_b = create_user(b, email_b)
    os.environ["LOGLENS_APPLICATION_ADMIN_IDS"] = f"{uid_a},{uid_b}"
    os.environ["LOGLENS_SAMPLE_EDITOR_EMAILS"] = f"{email_a},{email_b}"
    headers = {"X-LogLens-Management": "1"}

    def register(client, name):
        result = check_status(client.post("/api/applications", json={"name": name}, headers=headers),
                              201, "Register customer application")
        return result["application"]["id"], result["apiKey"]

    app_a, key_a = register(a, "Shared Service")
    app_b, key_b = register(b, "Shared Service")
    app_b_extra, key_b_extra = register(b, "B-only service")
    require(app_a != app_b, "Same name allowed under distinct owners")
    check_status(a.post("/api/applications", json={"name": "Shared Service"}, headers=headers),
                 409, "Same-owner duplicate rejected")
    check_status(a.post(f"/api/applications/{app_b}/rotate", headers=headers),
                 404, "Customer cannot rotate another customer's key")
    registered = check_status(a.get("/api/applications"), 200, "List owned registrations")
    require({item["id"] for item in registered["items"]} == {app_a}, "Application ownership")

    # Enable synthetic preferences for both owners; never make Slack network calls.
    with SessionLocal.begin() as db:
        for uid in (uid_a, uid_b):
            db.add(SlackPreference(
                user_id=uid, slack_user_id=f"FAKE-{uid}", slack_team_id="TEST",
                slack_enabled=True, high_enabled=True, critical_enabled=True,
                medium_enabled=True, low_enabled=True,
            ))

    deliveries = []
    async def fake_publish(payloads):
        ids = []
        for payload in payloads:
            message_id = str(uuid4())
            deliveries.append((message_id, payload))
            ids.append(message_id)
        return ids

    def ingest(client, key, application, marker):
        result = check_status(client.post("/api/logs/ingest", headers={"X-API-Key": key}, json={
            "application": application, "level": "ERROR", "message": marker
        }), 202, "Accept registered customer log")
        return result["logId"]

    with patch("app.ingestion_routes.publish_logs", fake_publish):
        lid_a = ingest(a, key_a, "Shared Service", "A-test-confidential-marker")
        lid_b = ingest(b, key_b, "Shared Service", "B-test-confidential-marker")
        lid_b_extra = ingest(b, key_b_extra, "B-only service", "B-extra-marker")
        check_status(a.post("/api/logs/ingest", headers={"X-API-Key": key_a}, json={
            "application": "B-only service", "level": "ERROR", "message": "rejected"
        }), 403, "Wrong application key rejected")
        check_status(a.post("/api/logs/ingest", headers={"X-API-Key": key_a}, json={
            "application": "Shared Service", "level": "ERROR", "message": "rejected",
            "registered_application_id": app_b
        }), 422, "Client cannot override trusted application identity")
        check_status(a.post("/api/logs/ingest", headers={"X-API-Key": "invalid-test-key"}, json={
            "application": "Shared Service", "level": "ERROR", "message": "rejected"
        }), 401, "Invalid key rejected")
    require(len(deliveries) == 3, "Only authorized messages published")

    parsed = {}
    for message_id, payload in deliveries:
        log = rabbitmq_consumer.parse_message(payload, message_id)
        log["ownerId"] = resolve_log_owner(log["registeredApplicationId"], log["application"])
        log.update(isError=True, severity="High", detectionMethod="log_level")
        incident = {
            "id": "incident-" + message_id, "title": "Test error",
            "severity": "High", "log": log,
        }
        require(save_log(log, incident) is True, "Persist authorized log and incident")
        require(save_log(log, incident) is False, "Duplicate delivery suppressed")
        parsed[message_id] = log

    # Previously existing cross-account notification must not be displayed or marked.
    with SessionLocal.begin() as db:
        db.add(Notification(user_id=uid_b, incident_id="incident-" + lid_a, is_read=False))

    for client, uid, own, foreign in (
        (a, uid_a, {lid_a}, lid_b),
        (b, uid_b, {lid_b, lid_b_extra}, lid_a),
    ):
        all_logs = check_status(client.get("/api/logs"), 200, "Get customer log history")
        require({x["id"] for x in all_logs["items"]} == own and all_logs["total"] == len(own),
                "Log history and count restricted to owner")
        check_status(client.get(f"/api/logs/{foreign}"), 404, "Foreign log detail denied")
        check_status(client.get("/api/logs/legacy-test"), 404, "Unassigned history denied")
        for route in ("/api/incidents", "/api/alerts"):
            incidents = check_status(client.get(route), 200, "Get customer incident list")
            require({x["log"]["id"] for x in incidents["items"]} == own,
                    "Only owned incidents returned")
        check_status(client.get(f"/api/incidents/incident-{foreign}"), 404,
                     "Foreign incident detail denied")
        check_status(client.get("/api/incidents/legacy-incident"), 404,
                     "Unassigned incident detail denied")
        check_status(client.get("/api/incidents/incident-" + next(iter(own))), 200,
                     "Owned incident detail remains accessible")
        summary = check_status(client.get("/api/dashboard/summary"), 200, "Dashboard summary")
        require(summary["totalLogs"] == len(own) and summary["detectedErrors"] == len(own),
                "Dashboard summary scoped")
        patterns = check_status(client.get("/api/dashboard/patterns"), 200, "Dashboard patterns")
        require(patterns["totalErrors"] == len(own), "Pattern statistics scoped")
        live = check_status(client.get("/api/dashboard/live-activity"), 200, "Live dashboard")
        require(live["logsChecked"] == len(own), "Live statistics scoped")
        activity = check_status(client.get("/api/dashboard/alert-activity"), 200, "Alert activity")
        require(activity["totalErrors"] == len(own), "Alert activity scoped")
        notices = check_status(client.get("/api/notifications/unread"), 200, "Notification list")
        require({n["incidentId"] for n in notices["items"]} == {"incident-" + x for x in own},
                "Only owned notifications exposed")
        denied = check_status(client.post("/api/notifications/read", json={
            "incidentId": "incident-" + foreign
        }), 200, "Try marking foreign notification read")
        require(denied["updatedCount"] == 0, "Foreign notification not changed")
        with SessionLocal() as db:
            rows = db.scalars(select(SlackDelivery).where(SlackDelivery.user_id == uid)).all()
            require({x.incident_id for x in rows} == {"incident-" + x for x in own},
                    "Only owned Slack deliveries queued")
    foreign_filter = check_status(a.get("/api/dashboard/live-activity", params={
        "application": "B-only service"
    }), 200, "Filter by foreign name")
    require(foreign_filter["logsChecked"] == 0 and
            "B-only service" not in foreign_filter["applications"], "Foreign application name not leaked")
    # Database enforces that application id AND owner agree.
    with SessionLocal() as db:
        db.add(Log(
            id="inconsistent-test", application="Shared Service",
            registered_application_id=app_b, owner_id=uid_a,
            timestamp=now, received_at=now, level="INFO", message="test",
            raw_log="test", is_error=False,
        ))
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            require(True, "Database rejects mismatched app and owner")
        else:
            db.rollback()
            raise AssertionError("Database allowed mismatched application owner")

    # Previously queued cross-account Slack delivery must not be sent.
    with SessionLocal.begin() as db:
        row = SlackDelivery(
            user_id=uid_b, incident_id="incident-" + lid_a, slack_user_id=f"FAKE-{uid_b}",
            slack_team_id="TEST", severity="high", status="sending", attempts=1,
            created_at=int(time.time()), next_attempt_at=int(time.time()),
            lease_token="test-lease", lease_until=int(time.time()) + 120,
        )
        db.add(row)
        db.flush()
        delivery_id = row.id
    require(get_delivery(delivery_id, "test-lease", "TEST") is None,
            "Old cross-account Slack delivery is refused")

    # Same normalized learned reference may be used with different labels by
    # different customers. Each tenant sees only its own entry.
    def reference(client, title):
        return check_status(client.post("/api/sample-errors", json={
            "source": "manual",
            "examples": [{"title": title, "application": "Shared Service",
                          "message": "custom integration reference marker", "severity": "High"}],
        }), 200, "Save customer error reference")

    reference(a, "Customer A reference")
    reference(b, "Customer B reference")
    for client, title, other, uid in (
        (a, "Customer A reference", "Customer B reference", uid_a),
        (b, "Customer B reference", "Customer A reference", uid_b),
    ):
        result = check_status(client.get("/api/sample-errors", params={"application": "Shared Service"}),
                              200, "Customer reference library")
        require([item["title"] for item in result["items"]] == [title], "Reference list scoped")
        from app.local_ai import normalize_message
        clean = normalize_message("custom integration reference marker", "Shared Service")
        require(match_reference("Shared Service", clean, uid)["title"] == title,
                "Classifier uses tenant-specific reference")
        require(match_reference("Shared Service", clean, None) is None, "Legacy classifier has no tenant reference")
        if uid == uid_b:
            other_id = check_status(a.get("/api/sample-errors", params={"application":"Shared Service"}),
                                    200, "Get owner reference")["items"][0]["id"].split("-")[-1]
            check_status(client.delete(f"/api/sample-errors/{other_id}"), 404,
                         "Foreign reference removal denied")

    previous = [(time.monotonic(), parsed[lid_b]), (time.monotonic(), parsed[lid_a])]
    trigger = {**parsed[lid_a], "id": "new-A"}
    related = rabbitmq_consumer.find_related_logs(trigger, previous)
    require([x["id"] for x in related] == [lid_a], "AI evidence restricted to same application and owner")

    # Real PostgreSQL activity grouping uses distinct owner/name buckets.
    boundary = int(time.time()) // 300 * 300
    activity_monitor.snapshot = activity_monitor.refresh_activity(boundary - 300, boundary + 300)
    scoped_a = activity_monitor.get_activity_snapshot(user_id=uid_a)
    scoped_b = activity_monitor.get_activity_snapshot(user_id=uid_b)
    require({x["application"] for x in scoped_a["results"]} == {"Shared Service"},
            "Activity baseline A has no B-only service")
    require({x["application"] for x in scoped_b["results"]} == {"Shared Service", "B-only service"},
            "Activity baseline B scoped separately")
    with SessionLocal() as db:
        count_rows = db.execute(select(TENANT_ACTIVITY_WINDOWS)).mappings().all()
        require({(x["owner_id"], x["application"]) for x in count_rows} ==
                {(uid_a, "Shared Service"), (uid_b, "Shared Service"), (uid_b, "B-only service")},
                "PostgreSQL window ownership")

    async def stream_test():
        stream = EventStream()
        initial = {"type": "status.updated", "data": {}}
        first, second = stream.subscribe(initial, uid_a), stream.subscribe(initial, uid_b)
        await anext(first)
        await anext(second)
        try:
            await stream.publish("log.received", {"marker": "unassigned"})
            await stream.publish("log.received", {"marker": "B-only"}, owner_id=uid_b)
            await stream.publish("log.received", {"marker": "A-only"}, owner_id=uid_a)
            await stream.publish("status.updated", {"backend": "ready"})
            require("A-only" in await asyncio.wait_for(anext(first), 2),
                    "A SSE gets only A event")
            require("B-only" in await asyncio.wait_for(anext(second), 2),
                    "B SSE gets only B event")
            require("status.updated" in await asyncio.wait_for(anext(first), 2),
                    "A SSE gets public status, no foreign event")
            require("status.updated" in await asyncio.wait_for(anext(second), 2),
                    "B SSE gets public status, no foreign event")
        finally:
            await first.aclose()
            await second.aclose()
    asyncio.run(stream_test())
    import json
    from types import SimpleNamespace
    from database.models import SampleError
    from app.sample_analysis import FileAnalysisRequest, read_records, analyse_file

    request = FileAnalysisRequest(
        filename="privacy-test.log",
        content=(
            "ERROR [Shared Service] Database failure SQLSTATE 53300; "
            "password=fixture-upload-secret\n"
            "-----BEGIN PRIVATE KEY-----\n"
            "FIXTURE-PRIVATE-KEY-BODY\n"
            "-----END PRIVATE KEY-----"
        )
    )

    require(
        "FIXTURE-PRIVATE-KEY-BODY" not in json.dumps(read_records(request)),
        "Multiline private keys removed before record splitting"
    )

    fake_detector = SimpleNamespace(
        classify=lambda log: {
            "isError": True,
            "severity": "High",
            "title": "password=fixture-title-secret",
            "detectionMethod": "test"
        }
    )

    with patch("app.sample_analysis.analysis_detector", return_value=fake_detector):
        result = analyse_file(request, owner_id=uid_a)

    output = json.dumps(result)

    require(
        "fixture-upload-secret" not in output
        and "fixture-title-secret" not in output
        and "FIXTURE-PRIVATE-KEY-BODY" not in output
        and "SQLSTATE 53300" in output,
        "Uploaded error analysis sanitized with technical evidence preserved"
    )

    check_status(
        a.post("/api/sample-errors", json={
            "source": "file",
            "sourceFilename": "sample-password=fixture-filename-secret.log",
            "examples": [{
                "application": "Shared Service",
                "title": "Database failure password=fixture-reference-title",
                "message": "Privacy regression marker password=fixture-reference-message",
                "note": "token=fixture-reference-note",
                "severity": "High"
            }]
        }),
        200, "Save sanitized error reference"
    )

    with SessionLocal() as db:
        rows = db.query(SampleError).filter(
            SampleError.created_by == uid_a
        ).all()

        row = next(x for x in rows if "Privacy regression marker" in x.message)

        stored = " ".join(str(value) for value in (
            row.title,
            row.message,
            row.normalized_message,
            row.note,
            row.source_filename
        ))

        require(
            all(secret not in stored for secret in (
                "fixture-reference-title",
                "fixture-reference-message",
                "fixture-reference-note",
                "fixture-filename-secret"
            )),
            "Confidential information excluded from stored references"
        )


    from database.models import User
    from app.user_routes import password_hasher
    from app.application_routes import hash_key

    with SessionLocal() as db:
        stored_user = db.get(User, uid_a)
        stored_app = db.get(RegisteredApplication, app_a)

        require(
            stored_user.password_hash != password
            and password_hasher.verify(password, stored_user.password_hash),
            "Password stored as a verifiable hash"
        )

        require(
            stored_app.key_digest == hash_key(key_a)
            and stored_app.key_digest != key_a,
            "Application API key stored as a digest"
        )

    check_status(
        a.post("/api/applications", json={
            "name": "password=fixture-secret"
        }, headers=headers),
        422, "Confidential application name rejected"
    )

    rotation = a.post(
        f"/api/applications/{app_a}/rotate",
        headers=headers
    )

    rotated = check_status(rotation, 200, "Rotate application API key")
    new_key = rotated["apiKey"]

    require(new_key != key_a, "Replacement key differs")
    require(
        rotation.headers.get("cache-control") == "no-store",
        "Credential response cannot be cached"
    )

    with patch("app.ingestion_routes.publish_logs", fake_publish):
        check_status(
            a.post("/api/logs/ingest", headers={"X-API-Key": key_a},
                   json={"application": "Shared Service",
                         "level": "INFO", "message": "test"}),
            401, "Old API key invalidated"
        )

        ingest(a, new_key, "Shared Service", "Replacement key test")

        check_status(
            a.post(f"/api/applications/{app_a}/revoke", headers=headers),
            200, "Revoke application API key"
        )

        check_status(
            a.post("/api/logs/ingest", headers={"X-API-Key": new_key},
                   json={"application": "Shared Service",
                         "level": "INFO", "message": "test"}),
            401, "Revoked API key rejected"
        )

    a.close()
    b.close()
    print("CUSTOMER ISOLATION ACCEPTANCE: PASSED", flush=True)


def main():
    # Connect only to create/drop an explicitly named disposable test DB.
    url = make_url(os.environ["DATABASE_URL"])
    if url.drivername != "postgresql+psycopg":
        raise RuntimeError("PostgreSQL test environment required")
    name = "loglens_isolation_test_" + uuid4().hex[:16]
    admin = create_engine(url, isolation_level="AUTOCOMMIT", hide_parameters=True)
    created = False
    try:
        with admin.connect() as c:
            c.execute(text(f'CREATE DATABASE "{name}"'))
            created = True
        os.environ["DATABASE_URL"] = url.set(database=name).render_as_string(hide_password=False)
        os.environ["JWT_SECRET_KEY"] = secrets.token_hex(32)
        os.environ["AUTH_COOKIE_SECURE"] = "false"
        os.environ["LOGLENS_ALLOW_LEGACY_INGESTION"] = "false"
        os.environ["GROQ_ALLOW_LOGS"] = "false"
        run_tests()
    finally:
        try:
            if created:
                from database.connection import engine
                engine.dispose()
        finally:
            if created:
                with admin.connect() as c:
                    c.execute(text(f'DROP DATABASE "{name}" WITH (FORCE)'))
                print("Disposable PostgreSQL test database removed", flush=True)
            admin.dispose()


if __name__ == "__main__":
    main()

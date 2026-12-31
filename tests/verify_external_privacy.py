import asyncio
import json
import os

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from app.ai_investigator import AIInvestigator, sanitize_text

fixtures = [
    ("Authorization: Basic Zml4dHVyZTpwYXNz", "Zml4dHVyZTpwYXNz"),
    ("Cookie: session=fixture-cookie", "fixture-cookie"),
    ('{"password":"fixture-password"}', "fixture-password"),
    ("API key ll_ing_" + "A" * 43, "ll_ing_" + "A" * 43),
    ("postgresql://user:fixture-db-password@localhost/db", "fixture-db-password"),
    ("phone=+94 77 123 4567", "+94 77 123 4567"),
    ("Email test@example.com", "test@example.com"),
    ("Bearer fixture-access-token", "fixture-access-token"),
    (
        "-----BEGIN PRIVATE KEY-----\nFAKE_KEY\n-----END PRIVATE KEY-----",
        "FAKE_KEY"
    ),
]

for message, secret in fixtures:
    assert secret not in sanitize_text(message)

print("PASS | Sensitive information redaction")

async def test():
    with patch.dict(os.environ, {"GROQ_ALLOW_LOGS": "false"}):
        investigator = AIInvestigator({"aiAPI": "connected"})

    assert investigator.client is None
    print("PASS | External AI disabled without permission")

    report = {
        "explanation": "Test",
        "cause": "Test",
        "impact": "Test",
        "evidence": "Test",
        "relatedLogs": [],
        "logsToCheck": [],
        "recommendations": [],
        "commands": [],
        "uncertainty": "Test"
    }

    create = AsyncMock(return_value=SimpleNamespace(
        choices=[SimpleNamespace(message=SimpleNamespace(
            content=json.dumps(report)
        ))]
    ))

    investigator.client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(create=create)
        )
    )

    trigger = {
        "id": "trigger-1",
        "ownerId": 1,
        "registeredApplicationId": 101,
        "application": "Privacy Test",
        "timestamp": "2026-12-31T00:00:00Z",
        "level": "ERROR",
        "message": "\n".join(message for message, _ in fixtures)
    }

    incident = {
        "id": "incident-1",
        "title": "password=title-secret",
        "severity": "High",
        "log": trigger
    }

    own = {
        **trigger, "id": "related-1",
        "message": "password=related-secret"
    }

    foreign = {
        **trigger, "id": "foreign-1",
        "ownerId": 2,
        "registeredApplicationId": 202,
        "message": "FOREIGN-CONFIDENTIAL-MARKER"
    }

    await investigator.request_report(incident, [own, foreign])

    payload = create.call_args.kwargs["messages"][1]["content"]
    context = json.loads(payload)

    for _, secret in fixtures:
        assert secret not in payload

    assert "title-secret" not in payload
    assert "related-secret" not in payload
    assert "FOREIGN-CONFIDENTIAL-MARKER" not in payload

    assert len(context["relatedCapturedLogs"]) == 1

    print("PASS | Outbound AI payload sanitized")
    print("PASS | Foreign customer data excluded")
    print("EXTERNAL PRIVACY REGRESSION: PASSED")

asyncio.run(test())

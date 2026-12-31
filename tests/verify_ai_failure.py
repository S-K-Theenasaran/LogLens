import asyncio
import os

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from app.ai_investigator import AIInvestigator

async def test():
    with patch.dict(os.environ, {"GROQ_ALLOW_LOGS": "false"}):
        investigator = AIInvestigator({"aiAPI": "connected"})

    started = asyncio.Event()
    release = asyncio.Event()

    async def failed_request(**kwargs):
        started.set()
        await release.wait()
        raise TimeoutError("Synthetic API failure")

    investigator.client = SimpleNamespace(
        chat=SimpleNamespace(
            completions=SimpleNamespace(create=failed_request)
        )
    )

    incident = {
        "id": "failure-test",
        "title": "Database Connection Failure",
        "severity": "High",
        "log": {
            "id": "test-log",
            "ownerId": 1,
            "registeredApplicationId": 101,
            "application": "Reliability Test",
            "level": "ERROR",
            "message": "Database connection refused"
        }
    }

    with patch.object(investigator, "publish_failure", AsyncMock()) as failure:
        with patch.object(investigator, "update_status", AsyncMock()):

            await investigator.submit(incident, [])
            tasks = list(investigator.pending)

            await asyncio.wait_for(started.wait(), 3)

            assert not tasks[0].done()
            print("PASS | Investigation submission is non-blocking")

            release.set()
            await asyncio.gather(*tasks)

            failure.assert_awaited_once()

            print("PASS | API failure handled safely")
            print("AI FAILURE REGRESSION: PASSED")

asyncio.run(test())

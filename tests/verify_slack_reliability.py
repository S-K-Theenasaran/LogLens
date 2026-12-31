from unittest.mock import Mock, patch
from app import slack_worker as worker


def test_delivery(attempts, outcome):
    delivery = {
        "id": 1,
        "attempts": attempts,
        "slack_user_id": "UTEST",
        "severity": "critical",
        "incident_id": "incident-12345678-1234-1234-1234-123456789012",
    }

    client = Mock()
    client.conversations_open.return_value = {
        "channel": {"id": "DTEST"}
    }

    if isinstance(outcome, Exception):
        client.chat_postMessage.side_effect = outcome
    else:
        client.chat_postMessage.return_value = outcome

    with (
        patch.object(worker, "get_delivery", return_value=delivery),
        patch.object(worker, "update_delivery", return_value=True) as update,
        patch.object(worker.time, "time", return_value=1000),
    ):
        delay = worker.process_delivery(client, "TTEST", 1, "test-lease")
        update.assert_called_once()
        return delay, update.call_args.args[2], update.call_args.kwargs


def slack_error(status, reason, headers=None):
    response = Mock()
    response.status_code = status
    response.headers = headers or {}
    response.get.return_value = reason
    return worker.SlackApiError("Synthetic failure", response)


_, status, values = test_delivery(1, TimeoutError())

assert status == "retrying"
assert values["next_attempt_at"] == 1002
print("PASS | Temporary failure schedules retry")


delay, status, values = test_delivery(
    1, slack_error(429, "ratelimited", {"Retry-After": "45"})
)

assert delay == 45
assert status == "retrying"
assert values["next_attempt_at"] == 1045
print("PASS | Slack rate limit respected")


_, status, values = test_delivery(2, {"ts": "1.000001"})

assert status == "sent"
assert values["last_error"] is None
print("PASS | Successful retry clears failure")


_, status, _ = test_delivery(worker.MAX_ATTEMPTS, TimeoutError())

assert status == "failed"
print("PASS | Maximum retry limit enforced")


reason = next(iter(worker.PERMANENT_ERRORS))

_, status, _ = test_delivery(1, slack_error(400, reason))

assert status == "failed"
print("PASS | Permanent failure stops retrying")

print("SLACK RELIABILITY REGRESSION: PASSED")

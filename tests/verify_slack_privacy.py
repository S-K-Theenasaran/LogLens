from unittest.mock import Mock, patch
from app.slack_worker import build_message, process_delivery

delivery = {
    "id": 1,
    "incident_id": "incident-12345678-1234-1234-1234-123456789012",
    "slack_user_id": "TEST-USER",
    "severity": "critical",
    "title": "password=confidential-password",
    "incident_status": "completed",
    "attempts": 1,
    "message": "CONFIDENTIAL-RAW-LOG",
}

client = Mock()
client.conversations_open.return_value = {
    "channel": {"id": "TEST-CHANNEL"}
}
client.chat_postMessage.return_value = {"ts": "test"}

with patch("app.slack_worker.get_delivery", return_value=delivery):
    with patch("app.slack_worker.update_delivery", return_value=True):
        process_delivery(client, "TEST-TEAM", 1, "test-lease")

payload = client.chat_postMessage.call_args.kwargs["text"]

assert "confidential-password" not in payload
assert "CONFIDENTIAL-RAW-LOG" not in payload
assert "Application error detected" in payload
assert "CRITICAL" in payload

print("PASS | Slack notification contains no raw confidential logs")

unsafe = {
    **delivery,
    "incident_id": "password=secret-id",
    "severity": "secret-severity"
}

payload = build_message(unsafe)

assert "secret-id" not in payload
assert "secret-severity" not in payload

print("PASS | Unsafe notification metadata rejected")
print("SLACK PRIVACY REGRESSION: PASSED")

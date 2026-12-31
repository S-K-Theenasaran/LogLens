import json

from app.ingestion_routes import LogRequest, build_payload
from app.rabbitmq_consumer import parse_message
from app.ai_investigator import prepare_log

secret = "fixture-only-password"
address = "192.0.2.123"

message = (
    f"Database connection failure SQLSTATE 53300 from {address}; "
    f"password={secret}"
)

request = LogRequest(
    application="Privacy Test",
    level="ERROR",
    message=message
)

payload = build_payload(request, 101)

assert secret not in json.dumps(payload)
assert "SQLSTATE 53300" in payload["raw_log"]
assert address in payload["raw_log"]

print("PASS | Confidential information removed before RabbitMQ")

direct_payload = {
    "application": "Privacy Test",
    "registered_application_id": 101,
    "level": "ERROR",
    "raw_log": message
}

log = parse_message(direct_payload)

assert secret not in log["message"]
assert secret not in log["rawLog"]
assert "SQLSTATE 53300" in log["message"]
assert address in log["message"]

print("PASS | Direct broker messages sanitized before storage")

external = prepare_log(log)

assert secret not in json.dumps(external)
assert address not in json.dumps(external)

print("PASS | Network addresses excluded from external AI")
print("INGESTION PRIVACY REGRESSION: PASSED")

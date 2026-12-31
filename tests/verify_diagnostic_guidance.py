from app.diagnostic_guidance import apply_diagnostic_guidance

cases = [
    ("PostgreSQL SQLSTATE 40P01 deadlock detected", True),
    ("JWT signature verification failed", False),
    ("Payment gateway request timed out", False),
    ("Worker terminated by out-of-memory killer", True),
    ("Unknown application error", False),
]

for message, expects_commands in cases:

    report = {
        "commands": ["UNVERIFIED COMMAND --secret example"],
        "recommendations": ["AI-generated suggestion"],
        "impact": "Unverified impact statement",
        "explanation": "Original AI explanation",
        "evidence": "Original captured evidence",
    }

    result = apply_diagnostic_guidance(
        report, {"message": message}
    )

    assert bool(result["commands"]) == expects_commands
    assert all(
        "--secret" not in command
        for command in result["commands"]
    )

    assert result["explanation"] == "Original AI explanation"
    assert result["evidence"] == "Original captured evidence"

    if message.startswith("Unknown"):
        assert "manual" in result["recommendations"][0].lower() or \
               "review" in result["recommendations"][0].lower()

    print("PASS |", message)

print("DIAGNOSTIC GUIDANCE REGRESSION: PASSED")

from app.activity_anomaly import analyse_application

def window(i, total=100, errors=1, warnings=3, critical=0):
    return {
        "application": "TestApp",
        "start": i * 300,
        "totalLogs": total,
        "infoCount": total - errors - warnings,
        "warningCount": warnings,
        "errorCount": errors,
        "criticalCount": critical,
        "debugCount": 0,
    }

history = [
    window(i, 100 + i % 5, 1 + i % 2)
    for i in range(24)
]

learning = analyse_application(history[:19], window(25))
assert learning["isAnomaly"] is None
print("PASS | Insufficient baseline")

normal = analyse_application(history, window(25))
assert normal["isAnomaly"] is False
print("PASS | Normal activity")

spike = analyse_application(
    history, window(25, 1000, 700, 150, 100)
)
assert spike["isAnomaly"] is True
assert spike["reasons"]
print("PASS | Statistical anomaly and supporting evidence")

print("ANOMALY REGRESSION: PASSED")

import json
import os
import time
import statistics
import urllib.request
import urllib.error

from uuid import uuid4

key = os.environ["LOGLENS_APPLICATION_API_KEY"]
run_id = uuid4().hex[:12]

ids = []
durations = []
failure = None
start = time.perf_counter()

for batch in range(240):

    delay = start + batch * 0.5 - time.perf_counter()

    if delay > 0:
        time.sleep(delay)

    logs = []

    for i in range(50):
        level = "INFO"
        message = f"Synthetic sustained test {run_id} batch {batch} event {i}"

        if i == 0 and batch in (0, 60, 120, 180):
            level = "ERROR"
            message += ": PostgreSQL SQLSTATE 40P01 deadlock detected"

        logs.append({
            "application": "LogLens Stress Test",
            "level": level,
            "message": message
        })

    request = urllib.request.Request(
        "http://127.0.0.1:8080/api/logs/batch",
        data=json.dumps({"logs": logs}).encode(),
        headers={
            "X-API-Key": key,
            "Content-Type": "application/json"
        },
        method="POST"
    )

    try:
        request_start = time.perf_counter()

        with urllib.request.urlopen(request, timeout=30) as response:
            result = json.load(response)

        durations.append(time.perf_counter() - request_start)
        ids.extend(result["logIds"])

        if result["acceptedCount"] != 50:
            failure = "Unexpected acceptance count"
            break

    except urllib.error.HTTPError as error:
        failure = f"HTTP {error.code}"
        break

    except Exception as error:
        failure = type(error).__name__
        break

elapsed = time.perf_counter() - start

print(json.dumps({
    "runId": run_id,
    "ids": ids,
    "accepted": len(ids),
    "seconds": round(elapsed, 2),
    "logsPerSec": round(len(ids) / elapsed, 2),
    "medianBatchMs": round(statistics.median(durations) * 1000, 2) if durations else None,
    "failure": failure
}))

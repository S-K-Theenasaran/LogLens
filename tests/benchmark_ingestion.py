import os
import json
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

key = os.environ["LOGLENS_APPLICATION_API_KEY"]

def send_batch(batch):
    payload = {
        "logs": [
            {
                "application": "LogLens Stress Test",
                "level": "INFO",
                "message": f"Synthetic load test {batch}-{i}"
            }
            for i in range(50)
        ]
    }

    request = urllib.request.Request(
        "http://127.0.0.1:8080/api/logs/batch",
        data=json.dumps(payload).encode(),
        headers={
            "X-API-Key": key,
            "Content-Type": "application/json"
        },
        method="POST"
    )

    with urllib.request.urlopen(request, timeout=60) as response:
        return json.load(response)["logIds"]

start = time.perf_counter()

with ThreadPoolExecutor(max_workers=4) as pool:
    batches = list(pool.map(send_batch, range(20)))

ids = [log_id for batch in batches for log_id in batch]

print(json.dumps({
    "ids": ids,
    "seconds": time.perf_counter() - start
}))


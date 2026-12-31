import os
import requests

from datetime import datetime, timezone


class LogLensClient:

    def __init__(self, base_url, api_key):

        self.base_url = base_url.rstrip("/")

        self.headers = {
            "X-API-Key": api_key,
            "Content-Type": "application/json"
        }

    def build_log(self, application, level, message):

        return {
            "application": application,
            "level": level.upper(),
            "message": message,
            "timestamp": datetime.now(
                timezone.utc
            ).isoformat()
        }

    def send_request(self, endpoint, payload):

        try:

            response = requests.post(
                f"{self.base_url}{endpoint}",
                headers=self.headers,
                json=payload,
                timeout=30
            )

            response.raise_for_status()

            return response.json()

        except requests.exceptions.HTTPError:

            print(
                f"LogLens API error: "
                f"{response.status_code}"
            )

            print(response.text)

        except requests.exceptions.Timeout:

            print("LogLens request timed out")

        except requests.exceptions.ConnectionError:

            print("Unable to connect to LogLens")

        except requests.exceptions.RequestException:

            print("LogLens request failed")

        return None

    def send_log(self, application, level, message):

        payload = self.build_log(
            application,
            level,
            message
        )

        return self.send_request(
            "/api/logs/ingest",
            payload
        )

    def send_batch(self, logs):

        return self.send_request(
            "/api/logs/batch",
            {"logs": logs}
        )


if __name__ == "__main__":

    api_key = os.getenv("LOGLENS_API_KEY")

    if not api_key:

        raise RuntimeError(
            "LOGLENS_API_KEY is not configured"
        )

    client = LogLensClient(
        base_url=os.getenv(
            "LOGLENS_API_URL",
            "http://127.0.0.1:8000"
        ),
        api_key=api_key
    )

    result = client.send_log(
        application="External Client Test",
        level="CRITICAL",
        message="Database connection refused"
    )

    print(result)
import os
import json
import time
import urllib.request
import urllib.error


ALLOWED_SEVERITIES = {"HIGH", "CRITICAL"}


def send_slack_alert(event, max_retries=3):

    severity = str(event["severity"]).upper()

    # Only HIGH and CRITICAL events trigger alerts.
    if severity not in ALLOWED_SEVERITIES:
        return False

    webhook_url = os.getenv("SLACK_WEBHOOK_URL")

    if not webhook_url:
        print("Slack webhook is not configured.")
        return False

    emoji = (
        ":rotating_light:"
        if severity == "CRITICAL"
        else ":warning:"
    )

    source_ip = event.get("source_ip") or "Unknown"

    message = (
        f"{emoji} *LogLens Security Alert*\n\n"
        f"*Severity:* {severity}\n"
        f"*Event:* {event['event_type']}\n"
        f"*Timestamp (UTC):* {event['timestamp']}\n"
        f"*Source IP:* {source_ip}\n"
        f"*Failed attempts:* {event.get('failed_attempts', 0)}\n\n"
        f"Please investigate this event."
    )

    payload = json.dumps({
        "text": message,
        "unfurl_links": False,
        "unfurl_media": False,
    }).encode("utf-8")

    for attempt in range(max_retries):

        try:
            request = urllib.request.Request(
                webhook_url,
                data=payload,
                headers={
                    "Content-Type": "application/json"
                },
                method="POST",
            )

            with urllib.request.urlopen(
                request,
                timeout=10,
            ) as response:

                if response.status == 200:
                    print(
                        f"Slack alert delivered: {severity}"
                    )
                    return True

        except urllib.error.HTTPError as error:

            print(f"Slack HTTP error: {error.code}")

            if error.code != 429 and error.code < 500:
                return False

        except (urllib.error.URLError, TimeoutError):
            print("Slack connection failed.")

        if attempt + 1 < max_retries:
            time.sleep(2 ** attempt)

    return False
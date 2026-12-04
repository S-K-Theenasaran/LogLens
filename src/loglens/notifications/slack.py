import os
import json
import time
import urllib.request
import urllib.error

from dotenv import load_dotenv

load_dotenv()


ALLOWED_SEVERITIES = {"HIGH", "CRITICAL"}


def send_slack_alert(event, max_retries=3):

    severity = str(
        event["severity"]
    ).strip().upper()

    # Only HIGH and CRITICAL trigger notifications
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

    component = (
        event.get("component") or "Unknown"
    )

    source_ip = (
        event.get("source_ip") or "Not available"
    )

    event_type = str(
        event["event_type"]
    ).replace("_", " ").title()

    description = event.get(
        "description",
        "No additional information available."
    )

    failed_attempts = event.get(
        "failed_attempts", 0
    )

    message = (
        f"{emoji} *LogLens Incident Alert*\n\n"
        f"*Risk Level:* {severity}\n"
        f"*Affected Service:* {component}\n"
        f"*Incident:* {event_type}\n"
        f"*Timestamp (UTC):* {event['timestamp']}\n\n"
        f"*What happened:*\n"
        f"{description}\n\n"
        f"*Source IP:* {source_ip}\n"
    )

    if failed_attempts:
        message += (
            f"*Failed Attempts:* {failed_attempts}\n"
        )

    message += (
        "\n*Recommended Action:*\n"
        f"Investigate recent activity affecting "
        f"{component} and review the related logs."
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
                        f"Slack alert delivered: "
                        f"{severity} | {component}"
                    )

                    return True

        except urllib.error.HTTPError as error:

            print(
                f"Slack HTTP error: {error.code}"
            )

            if error.code != 429 and error.code < 500:
                return False

        except (
            urllib.error.URLError,
            TimeoutError
        ):

            print("Slack connection failed.")

        if attempt + 1 < max_retries:

            time.sleep(2 ** attempt)

    return False
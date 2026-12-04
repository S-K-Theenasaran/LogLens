import json
import sqlite3

from loglens.messaging.connection import get_connection

from loglens.messaging.producer import QUEUE_NAME

from loglens.ingest.parser import parse_log_line

from loglens.storage.database import (
    initialize_database,
    save_live_log,
)


# ==========================================
# DISPLAY STORED LOG INFORMATION
# ==========================================

def display_log_details(parsed_log):

    level = parsed_log["level"]

    component = parsed_log["component"]

    print(
        f"Log received and stored | "
        f"{level} | {component}",
        flush=True
    )

    if level not in {
        "ERROR",
        "CRITICAL",
        "FATAL"
    } and not (
        parsed_log.get("exception_type")
        or parsed_log.get("error_code")
    ):
        return

    print("-" * 60)

    print("Technical error detected")

    print(f"Component: {component}")

    print(f"Level: {level}")

    print(
        f"Exception: "
        f"{parsed_log.get('exception_type') or 'Unknown'}"
    )

    print(
        f"Error code: "
        f"{parsed_log.get('error_code') or 'Unknown'}"
    )

    print(
        f"Language: "
        f"{parsed_log.get('programming_language') or 'Unknown'}"
    )

    source_file = parsed_log.get("source_file")

    source_line = parsed_log.get("source_line")

    source_column = parsed_log.get("source_column")

    if source_file:

        print(f"Source file: {source_file}")

    if source_line is not None:

        print(f"Source line: {source_line}")

    if source_column is not None:

        print(f"Source column: {source_column}")

    print(
        f"Stack trace available: "
        f"{parsed_log.get('has_stack_trace', False)}"
    )

    print("-" * 60, flush=True)


# ==========================================
# PROCESS INCOMING RABBITMQ MESSAGE
# ==========================================

def process_message(
    channel,
    method,
    properties,
    body
):

    try:

        message = json.loads(
            body.decode("utf-8")
        )

        if not isinstance(message, dict):

            raise ValueError(
                "Message must be a JSON object"
            )

        raw_log = message.get("raw_log")

        if (
            not isinstance(raw_log, str)
            or not raw_log.strip()
        ):

            raise ValueError(
                "Invalid log message"
            )

        # Preserve the complete original log,
        # including multiline stack traces.

        parsed_log = parse_log_line(raw_log)

        if parsed_log is None:

            raise ValueError(
                "Unable to parse log"
            )

    except (
        ValueError,
        KeyError,
        TypeError
    ) as error:

        print(
            f"Invalid message: {error}",
            flush=True
        )

        channel.basic_nack(
            delivery_tag=method.delivery_tag,
            requeue=False
        )

        return

    # Store the original log and technical metadata.

    try:

        save_live_log(
            parsed_log,
            raw_log
        )

    except sqlite3.Error as error:

        print(
            f"Database error: {error}",
            flush=True
        )

        channel.basic_nack(
            delivery_tag=method.delivery_tag,
            requeue=True
        )

        channel.stop_consuming()

        return

    # Acknowledge only after successful storage.

    channel.basic_ack(
        delivery_tag=method.delivery_tag
    )

    display_log_details(parsed_log)


# ==========================================
# START RABBITMQ CONSUMER
# ==========================================

def start_consumer():

    initialize_database()

    connection = get_connection()

    try:

        channel = connection.channel()

        channel.queue_declare(
            queue=QUEUE_NAME,
            durable=True
        )

        channel.basic_qos(
            prefetch_count=1
        )

        channel.basic_consume(
            queue=QUEUE_NAME,
            on_message_callback=process_message,
            auto_ack=False
        )

        print("LogLens consumer started.")

        print("Technical error extraction enabled.")

        print("Multiline stack trace support enabled.")

        print("Technical metadata storage enabled.")

        print("Waiting for incoming logs...", flush=True)

        channel.start_consuming()

    except KeyboardInterrupt:

        print("Consumer stopped.")

    finally:

        if connection.is_open:

            connection.close()


# ==========================================
# MAIN
# ==========================================

if __name__ == "__main__":
    start_consumer()
import json
import sqlite3

from loglens.messaging.connection import get_connection
from loglens.messaging.producer import QUEUE_NAME
from loglens.ingest.parser import parse_log_line
from loglens.storage.database import (
    initialize_database,
    save_live_log
)


def process_message(channel, method, properties, body):
    try:
        message = json.loads(body.decode("utf-8"))

        raw_log = message["raw_log"]

        if not isinstance(raw_log, str) or not raw_log.strip():
            raise ValueError("Invalid log message")

        parsed_log = parse_log_line(raw_log)

        if parsed_log is None:
            raise ValueError("Unable to parse log")

    except (ValueError, KeyError, TypeError) as error:
        print("Invalid message:", error)

        channel.basic_nack(
            delivery_tag=method.delivery_tag,
            requeue=False
        )
        return

    try:
        save_live_log(parsed_log, raw_log)

    except sqlite3.Error as error:
        print("Database error:", error)

        channel.basic_nack(
            delivery_tag=method.delivery_tag,
            requeue=True
        )

        channel.stop_consuming()
        return

    print("Log received and stored:", raw_log)

    channel.basic_ack(
        delivery_tag=method.delivery_tag
    )


def start_consumer():
    initialize_database()

    connection = get_connection()

    try:
        channel = connection.channel()

        channel.queue_declare(
            queue=QUEUE_NAME,
            durable=True
        )

        channel.basic_qos(prefetch_count=1)

        channel.basic_consume(
            queue=QUEUE_NAME,
            on_message_callback=process_message,
            auto_ack=False
        )

        print("Waiting for incoming logs...")

        channel.start_consuming()

    except KeyboardInterrupt:
        print("Consumer stopped.")

    finally:
        connection.close()


if __name__ == "__main__":
    start_consumer()
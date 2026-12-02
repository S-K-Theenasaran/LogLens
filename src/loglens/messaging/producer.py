import json
import pika

from loglens.messaging.connection import get_connection


QUEUE_NAME = "loglens.raw_logs"


def publish_log(log_message):
    connection = get_connection()

    try:
        channel = connection.channel()

        channel.queue_declare(
            queue=QUEUE_NAME,
            durable=True
        )

        channel.confirm_delivery()

        message = {
            "raw_log": log_message
        }

        channel.basic_publish(
            exchange="",
            routing_key=QUEUE_NAME,
            body=json.dumps(message).encode("utf-8"),
            properties=pika.BasicProperties(
                delivery_mode=2,
                content_type="application/json"
            ),
            mandatory=True
        )

        print("Log published successfully")

    finally:
        connection.close()
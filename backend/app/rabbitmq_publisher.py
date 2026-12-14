import asyncio
import json
import logging

from uuid import uuid4

import aio_pika


from pamqp.commands import Basic

from app.rabbitmq_consumer import (
    RABBITMQ_URL,
    QUEUE_NAME,
)


logger = logging.getLogger("loglens.publisher")


class PublishFailed(Exception):

    def __init__(
        self,
        accepted_ids,
        uncertain_id=None
    ):

        super().__init__("RabbitMQ publication failed")

        self.accepted_ids = accepted_ids

        self.uncertain_id = uncertain_id


async def publish_logs(payloads):

    accepted_ids = []

    current_id = None

    try:

        async with asyncio.timeout(20):

            connection = await aio_pika.connect(
                RABBITMQ_URL,
                timeout=5
            )

            async with connection:

                channel = await connection.channel(
                    publisher_confirms=True,
                    on_return_raises=True
                )

                for payload in payloads:

                    current_id = str(uuid4())

                    message = aio_pika.Message(

                        body=json.dumps(
                            payload,
                            ensure_ascii=False
                        ).encode("utf-8"),

                        content_type="application/json",

                        delivery_mode=(
                            aio_pika.DeliveryMode.PERSISTENT
                        ),

                        message_id=current_id

                    )

                    confirmation = (
                        await channel.default_exchange.publish(

                            message,

                            routing_key=QUEUE_NAME,

                            mandatory=True,

                            timeout=5

                        )
                    )

                    if (
                        confirmation is not True
                        and not isinstance(
                            confirmation,
                            Basic.Ack
                        )
                    ):

                        raise RuntimeError(
                            "Message was not confirmed"
                        )

                    accepted_ids.append(current_id)

                    logger.info(
                        "API LOG ACCEPTED | %s",
                        current_id
                    )

                    current_id = None

        return accepted_ids

    except Exception as error:

        logger.warning(
            "RabbitMQ publishing failed | %s",
            type(error).__name__
        )

        raise PublishFailed(
            accepted_ids,
            current_id
        ) from error

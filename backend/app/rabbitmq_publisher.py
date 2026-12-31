import asyncio
import json
import logging

from uuid import uuid4

import aio_pika
from pamqp.commands import Basic

from app.rabbitmq_consumer import RABBITMQ_URL, QUEUE_NAME

logger = logging.getLogger("loglens.publisher")

CONFIRM_WINDOW = 10


class PublishFailed(Exception):

    def __init__(
        self,
        accepted_ids,
        uncertain_id=None,
        *,
        uncertain_ids=None,
        accepted_indexes=None,
        uncertain_indexes=None,
        unattempted_indexes=None,
    ):
        super().__init__("RabbitMQ publication failed")

        self.accepted_ids = accepted_ids
        self.uncertain_ids = (
            uncertain_ids
            if uncertain_ids is not None
            else ([uncertain_id] if uncertain_id else [])
        )

        self.uncertain_id = (
            self.uncertain_ids[0]
            if self.uncertain_ids else None
        )

        self.accepted_indexes = accepted_indexes or []
        self.uncertain_indexes = uncertain_indexes or []
        self.unattempted_indexes = unattempted_indexes or []


async def publish_logs(payloads):

    planned = [(str(uuid4()), payload) for payload in payloads]

    attempted = set()
    confirmed = set()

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

                async def publish_one(index):

                    log_id, payload = planned[index]

                    message = aio_pika.Message(
                        body=json.dumps(
                            payload, ensure_ascii=False
                        ).encode("utf-8"),
                        content_type="application/json",
                        delivery_mode=aio_pika.DeliveryMode.PERSISTENT,
                        message_id=log_id
                    )

                    attempted.add(index)

                    confirmation = await channel.default_exchange.publish(
                        message,
                        routing_key=QUEUE_NAME,
                        mandatory=True,
                        timeout=5
                    )

                    if (
                        confirmation is not True
                        and not isinstance(confirmation, Basic.Ack)
                    ):
                        raise RuntimeError("Message not confirmed")

                    confirmed.add(index)

                    logger.info("API LOG ACCEPTED | %s", log_id)

                for start in range(0, len(planned), CONFIRM_WINDOW):

                    stop = min(start + CONFIRM_WINDOW, len(planned))

                    results = await asyncio.gather(
                        *(publish_one(i) for i in range(start, stop)),
                        return_exceptions=True
                    )

                    if any(isinstance(result, BaseException) for result in results):
                        raise RuntimeError("Batch confirmation incomplete")

        return [planned[i][0] for i in sorted(confirmed)]

    except Exception as error:

        accepted_indexes = sorted(confirmed)
        uncertain_indexes = sorted(attempted - confirmed)
        unattempted_indexes = sorted(set(range(len(planned))) - attempted)

        logger.warning(
            "RabbitMQ publishing failed | %s",
            type(error).__name__
        )

        raise PublishFailed(
            [planned[i][0] for i in accepted_indexes],
            uncertain_ids=[planned[i][0] for i in uncertain_indexes],
            accepted_indexes=accepted_indexes,
            uncertain_indexes=uncertain_indexes,
            unattempted_indexes=unattempted_indexes
        ) from error

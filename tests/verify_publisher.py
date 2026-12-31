import asyncio
import json

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from app import rabbitmq_publisher as pub
from app import ingestion_routes as routes


class Exchange:

    def __init__(self, failures=()):
        self.failures = set(failures)
        self.ids = {}
        self.active = 0
        self.peak = 0

    async def publish(self, message, **kwargs):

        index = json.loads(message.body)["index"]

        assert kwargs["mandatory"] is True
        assert message.delivery_mode == pub.aio_pika.DeliveryMode.PERSISTENT

        self.ids[index] = message.message_id
        self.active += 1
        self.peak = max(self.peak, self.active)

        try:
            await asyncio.sleep(0.01)

            if index in self.failures:
                raise TimeoutError("Synthetic confirmation failure")

            return True

        finally:
            self.active -= 1


class Connection:

    def __init__(self, exchange):
        self.exchange = exchange

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False

    async def channel(self, **kwargs):
        assert kwargs["publisher_confirms"] is True
        assert kwargs["on_return_raises"] is True
        return SimpleNamespace(default_exchange=self.exchange)


async def main():

    exchange = Exchange()

    with patch.object(
        pub.aio_pika, "connect",
        new=AsyncMock(return_value=Connection(exchange))
    ):
        ids = await pub.publish_logs(
            [{"index": i} for i in range(25)]
        )

    assert ids == [exchange.ids[i] for i in range(25)]
    assert len(set(ids)) == 25
    assert 1 < exchange.peak <= pub.CONFIRM_WINDOW

    print("PASS | Bounded concurrent confirmations")

    exchange = Exchange(failures={3, 7})
    failure = None

    with patch.object(
        pub.aio_pika, "connect",
        new=AsyncMock(return_value=Connection(exchange))
    ):
        try:
            await pub.publish_logs(
                [{"index": i} for i in range(15)]
            )
        except pub.PublishFailed as error:
            failure = error

    assert failure is not None

    assert failure.accepted_indexes == [
        0, 1, 2, 4, 5, 6, 8, 9
    ]
    assert failure.uncertain_indexes == [3, 7]
    assert failure.unattempted_indexes == [10, 11, 12, 13, 14]

    assert failure.uncertain_ids == [
        exchange.ids[3], exchange.ids[7]
    ]

    print("PASS | Partial confirmations tracked accurately")

    with patch.object(
        routes, "publish_logs",
        new=AsyncMock(side_effect=failure)
    ):
        try:
            await routes.submit_logs([
                routes.LogRequest(
                    application="Test",
                    level="INFO",
                    message="Synthetic"
                )
                for _ in range(15)
            ], 1)
        except HTTPException as error:
            assert error.status_code == 503
            assert error.detail["acceptedCount"] == 8
            assert error.detail["uncertainIndexes"] == [3, 7]
            assert len(error.detail["uncertainLogIds"]) == 2
        else:
            raise AssertionError("Expected HTTP 503")

    print("PASS | Partial failure API response")

    with patch.object(
        pub.aio_pika, "connect",
        new=AsyncMock(side_effect=ConnectionError("Unavailable"))
    ):
        try:
            await pub.publish_logs([{"index": 0}])
        except pub.PublishFailed as error:
            assert error.accepted_ids == []
            assert error.uncertain_ids == []
            assert error.unattempted_indexes == [0]
        else:
            raise AssertionError("Expected publication failure")

    print("PASS | Broker outage handled safely")
    print("PUBLISHER REGRESSION: PASSED")


asyncio.run(main())

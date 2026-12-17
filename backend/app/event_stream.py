import asyncio
import json


class EventStream:
    def __init__(self):
        self.clients = set()

    async def publish(self, event_type, data):
        event = json.dumps({
            "type": event_type,
            "data": data
        }, ensure_ascii=False)

        for client in tuple(self.clients):
            try:
                client.put_nowait(event)

            except asyncio.QueueFull:
                self.clients.discard(client)

                while not client.empty():
                    client.get_nowait()

                client.put_nowait(None)

    async def subscribe(self, initial_event):
        queue = asyncio.Queue(maxsize=1000)
        self.clients.add(queue)

        try:
            yield f"data: {json.dumps(initial_event)}\n\n"

            while True:
                try:
                    event = await asyncio.wait_for(
                        queue.get(),
                        timeout=15
                    )

                    if event is None:
                        break

                    yield f"data: {event}\n\n"

                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"

        finally:
            self.clients.discard(queue)


event_stream = EventStream()

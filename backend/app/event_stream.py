import asyncio
import json


class EventStream:
    def __init__(self):
        self.clients = {}

    async def publish(self, event_type, data, *, owner_id=None):
        broadcast = event_type == "status.updated"
        if not broadcast and owner_id is None:
            return

        event = json.dumps({
            "type": event_type,
            "data": data
        }, ensure_ascii=False)

        for client, subscriber_id in tuple(self.clients.items()):
            if not broadcast and subscriber_id != owner_id:
                continue
            try:
                client.put_nowait(event)
            except asyncio.QueueFull:
                self.clients.pop(client, None)
                while not client.empty():
                    client.get_nowait()
                client.put_nowait(None)

    async def subscribe(self, initial_event, user_id):
        if user_id is None:
            raise ValueError("Customer identity is required")
        queue = asyncio.Queue(maxsize=1000)
        self.clients[queue] = user_id

        try:
            yield f"data: {json.dumps(initial_event)}\n\n"

            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=15)
                    if event is None:
                        break
                    yield f"data: {event}\n\n"
                except asyncio.TimeoutError:
                    yield ": heartbeat\n\n"
        finally:
            self.clients.pop(queue, None)


event_stream = EventStream()

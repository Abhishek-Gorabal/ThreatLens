import asyncio
import logging
from typing import Set, Dict, Any

logger = logging.getLogger("threatlens.broadcaster")


class TelemetryEventBroadcaster:
    """In-memory pub/sub event broadcaster delivering live telemetry events to SSE clients."""

    def __init__(self):
        self._subscribers: Set[asyncio.Queue] = set()
        self._lock = asyncio.Lock()

    @property
    def active_subscribers_count(self) -> int:
        return len(self._subscribers)

    async def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        async with self._lock:
            self._subscribers.add(queue)
        logger.debug(f"New SSE client subscribed. Active connections: {len(self._subscribers)}")
        return queue

    async def unsubscribe(self, queue: asyncio.Queue):
        async with self._lock:
            self._subscribers.discard(queue)
        logger.debug(f"SSE client unsubscribed. Active connections: {len(self._subscribers)}")

    async def broadcast(self, event_data: Dict[str, Any]):
        """Non-blocking broadcast to all active client queues with slow-consumer protection."""
        async with self._lock:
            subscribers = list(self._subscribers)

        for q in subscribers:
            try:
                if q.full():
                    try:
                        q.get_nowait()
                    except asyncio.QueueEmpty:
                        pass
                q.put_nowait(event_data)
            except Exception as e:
                logger.debug(f"Error buffering event for subscriber: {e}")


telemetry_broadcaster = TelemetryEventBroadcaster()

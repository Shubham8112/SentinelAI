"""WebSocket connection manager for real-time SOC dashboard updates."""

import asyncio
import json
from typing import Any, Dict, Set
from fastapi import WebSocket


class SecurityEventBroadcaster:
    """Manages active WebSocket clients and broadcasts live security events."""

    def __init__(self):
        self.active_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.active_connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self.active_connections.discard(websocket)

    async def broadcast(self, event_type: str, payload: Dict[str, Any]) -> None:
        if not self.active_connections:
            return
        message = json.dumps({"type": event_type, "data": payload}, default=str)
        stale: list[WebSocket] = []
        for ws in list(self.active_connections):
            try:
                await ws.send_text(message)
            except Exception:
                stale.append(ws)
        for ws in stale:
            self.disconnect(ws)

    def broadcast_sync(self, event_type: str, payload: Dict[str, Any]) -> None:
        """Schedule broadcast from synchronous FastAPI route handlers if an event loop exists."""
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast(event_type, payload))
        except RuntimeError:
            # No active event loop (e.g. direct unit tests)
            pass


broadcaster = SecurityEventBroadcaster()

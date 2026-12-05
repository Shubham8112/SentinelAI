"""WebSocket connection manager for live security event streaming."""

import asyncio
from typing import Any, Dict, Set
from fastapi import WebSocket


class WebSocketManager:
    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.add(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        self._connections.discard(websocket)

    async def broadcast(self, message: Dict[str, Any]) -> None:
        if not self._connections:
            return
        dead: list[WebSocket] = []
        for ws in list(self._connections):
            try:
                await ws.send_json(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self._connections.discard(ws)

    def emit_from_sync(self, message: Dict[str, Any]) -> None:
        """Best-effort broadcast when invoked from a synchronous FastAPI route."""
        if not self._connections:
            return
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.broadcast(message))
        except RuntimeError:
            # No active event loop in current thread (e.g., unit test)
            pass


ws_manager = WebSocketManager()

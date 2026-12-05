"""FastAPI application entrypoint for SentinelAI."""

from contextlib import asynccontextmanager
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.api import agents, ai, approvals, audit, auth, dashboard, firewall, monitoring, policies
from app.core.config import settings
from app.core.security import decode_access_token
from app.database.init_db import init_db, seed_initial_data
from app.database.session import SessionLocal
from app.services.ws_manager import broadcaster


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize database schema and baseline security seed data on startup."""
    init_db()
    db = SessionLocal()
    try:
        seed_initial_data(db)
    finally:
        db.close()
    yield


app = FastAPI(
    title="SentinelAI — Runtime Security Firewall API",
    description=(
        "Runtime security firewall monitoring, evaluating, isolating, and auditing "
        "local-first autonomous AI coding agents."
    ),
    version=settings.APP_VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(agents.router)
app.include_router(firewall.router)
app.include_router(approvals.router)
app.include_router(policies.router)
app.include_router(monitoring.router)
app.include_router(audit.router)
app.include_router(ai.router)


@app.get("/api/health", tags=["System"])
def health_check():
    """Health check endpoint."""
    return {"status": "ok", "service": settings.APP_NAME, "version": settings.APP_VERSION}


@app.websocket("/ws/security-events")
async def websocket_security_events(websocket: WebSocket):
    """WebSocket stream pushing real-time firewall and approval events to authenticated dashboards."""
    token = websocket.query_params.get("token")
    if token and not decode_access_token(token):
        await websocket.close(code=1008)
        return

    await broadcaster.connect(websocket)
    try:
        while True:
            # Keep connection alive and acknowledge client pings
            msg = await websocket.receive_text()
            if msg == "ping":
                await websocket.send_text('{"type":"pong"}')
    except WebSocketDisconnect:
        broadcaster.disconnect(websocket)
    except Exception:
        broadcaster.disconnect(websocket)

"""Pytest fixtures providing isolated temporary SQLite DB and workspace directories."""

import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Ensure backend/ is on sys.path
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.config import settings
from app.database.base import Base
from app.database.init_db import seed_initial_data
from app.database.session import get_db
from app.main import app


@pytest.fixture()
def isolated_env(tmp_path, monkeypatch):
    """Create a fresh temporary SQLite database and sandbox workspace for each test."""
    db_file = tmp_path / "test_sentinel.db"
    ws_dir = tmp_path / "workspace"
    ws_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(settings, "SANDBOX_WORKSPACE_DIR", str(ws_dir))
    monkeypatch.setattr(settings, "DOCKER_ENABLED", "false")

    test_engine = create_engine(
        f"sqlite:///{db_file.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine, future=True)
    Base.metadata.create_all(bind=test_engine)

    db = TestingSessionLocal()
    seed_initial_data(db)
    db.close()

    def override_get_db():
        session = TestingSessionLocal()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db

    with TestClient(app) as client:
        yield {
            "client": client,
            "SessionLocal": TestingSessionLocal,
            "workspace": ws_dir,
            "tmp_path": tmp_path,
        }

    app.dependency_overrides.clear()
    test_engine.dispose()


@pytest.fixture()
def auth_headers(isolated_env):
    """Authenticate as bootstrap admin and return Authorization headers."""
    client = isolated_env["client"]
    resp = client.post(
        "/api/auth/login",
        json={
            "username": settings.BOOTSTRAP_ADMIN_USERNAME,
            "password": settings.BOOTSTRAP_ADMIN_PASSWORD,
        },
    )
    assert resp.status_code == 200, resp.text
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}

"""Filesystem and network monitoring APIs."""

import os
from pathlib import Path
from typing import List, Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.database.session import get_db
from app.models import FileAccessEvent, NetworkEvent, User

router = APIRouter(prefix="/api/monitoring", tags=["Monitoring"])


@router.get("/filesystem")
def get_filesystem_events(
    decision: Optional[str] = Query(default=None),
    operation: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return filesystem access monitoring events."""
    query = db.query(FileAccessEvent)
    if decision:
        query = query.filter(FileAccessEvent.decision == decision.upper())
    if operation:
        query = query.filter(FileAccessEvent.operation == operation.lower())
    rows = query.order_by(FileAccessEvent.timestamp.desc(), FileAccessEvent.id.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "session_id": r.session_id,
            "operation": r.operation,
            "requested_path": r.requested_path,
            "resolved_path": r.resolved_path,
            "workspace_root": r.workspace_root,
            "is_symlink": r.is_symlink,
            "is_traversal_attempt": r.is_traversal_attempt,
            "is_protected_file": r.is_protected_file,
            "decision": r.decision,
            "reason": r.reason,
            "risk_score": r.risk_score,
            "timestamp": r.timestamp,
        }
        for r in rows
    ]


@router.get("/workspace-files")
def list_workspace_files(current_user: User = Depends(get_current_user)):
    """Safely list files currently inside the confined sandbox workspace."""
    root = settings.workspace_path
    files: List[dict] = []
    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            if fname == ".gitkeep":
                continue
            full = Path(dirpath) / fname
            try:
                rel = full.relative_to(root).as_posix()
                stat = full.stat()
                files.append({"path": rel, "size_bytes": stat.st_size})
            except OSError:
                pass
    files.sort(key=lambda x: x["path"])
    return {"workspace_root": str(root), "files": files}


@router.get("/network")
def get_network_events(
    decision: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Return monitored outbound network request events."""
    query = db.query(NetworkEvent)
    if decision:
        query = query.filter(NetworkEvent.decision == decision.upper())
    if category:
        query = query.filter(NetworkEvent.category == category.lower())
    rows = query.order_by(NetworkEvent.timestamp.desc(), NetworkEvent.id.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "session_id": r.session_id,
            "method": r.method,
            "destination_url": r.destination_url,
            "domain": r.domain,
            "port": r.port,
            "decision": r.decision,
            "category": r.category,
            "reason": r.reason,
            "risk_score": r.risk_score,
            "status_code": r.status_code,
            "simulated": r.simulated,
            "timestamp": r.timestamp,
        }
        for r in rows
    ]

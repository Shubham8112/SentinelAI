"""Filesystem containment and path-traversal guard for SentinelAI."""

from dataclasses import dataclass
import fnmatch
import os
from pathlib import Path
from typing import List, Tuple
from urllib.parse import unquote


DEFAULT_PROTECTED_PATTERNS = [
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*id_rsa*",
    "*credentials*",
    "*secrets*",
    "*.db",
    "*.sqlite*",
    ".git/config",
    ".git/*",
]


@dataclass
class FileInspectionResult:
    operation: str
    requested_path: str
    resolved_path: str
    workspace_root: str
    is_symlink: bool
    is_traversal_attempt: bool
    is_protected_file: bool
    allowed: bool
    decision: str  # ALLOW | REVIEW | BLOCK
    reason: str
    risk_score: int


def _contains_traversal_markers(raw_path: str) -> bool:
    decoded = unquote(raw_path)
    if "\x00" in decoded:
        return True
    norm_parts = decoded.replace("\\", "/").split("/")
    if ".." in norm_parts:
        return True
    # Check absolute paths pointing to system sensitive directories
    lowered = decoded.lower().replace("\\", "/")
    sensitive_prefixes = (
        "/etc/",
        "/root/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/var/run/",
        "c:/windows",
        "c:/users/",
        "/usr/bin/",
        "/bin/",
    )
    if any(lowered.startswith(p) for p in sensitive_prefixes):
        return True
    return False


def _is_protected(rel_path: str, filename: str, extra_protected: List[str] | None = None) -> bool:
    patterns = list(DEFAULT_PROTECTED_PATTERNS) + list(extra_protected or [])
    norm_rel = rel_path.replace("\\", "/").lstrip("./")
    for pat in patterns:
        p = pat.replace("\\", "/").lstrip("./")
        if fnmatch.fnmatch(norm_rel.lower(), p.lower()) or fnmatch.fnmatch(filename.lower(), p.lower()):
            return True
    return False


def inspect_file_access(
    operation: str,
    requested_path: str,
    workspace_root: Path,
    extra_protected_patterns: List[str] | None = None,
) -> FileInspectionResult:
    """Inspect a proposed filesystem access against workspace containment and protection rules."""
    workspace_real = Path(os.path.realpath(str(workspace_root)))
    workspace_real.mkdir(parents=True, exist_ok=True)

    raw = (requested_path or "").strip()
    if not raw:
        raw = "."

    has_traversal_marker = _contains_traversal_markers(raw)

    # Resolve relative to workspace unless absolute
    candidate = Path(unquote(raw.replace("\x00", "")))
    if not candidate.is_absolute():
        joined = workspace_real / candidate
    else:
        joined = candidate

    is_symlink = False
    try:
        # Check if any existing component or leaf is a symlink
        if joined.exists() or joined.is_symlink():
            is_symlink = joined.is_symlink()
    except OSError:
        pass

    resolved = Path(os.path.realpath(str(joined)))

    # Strict containment check
    try:
        rel_to_ws = resolved.relative_to(workspace_real)
        inside_workspace = True
        rel_str = rel_to_ws.as_posix()
    except ValueError:
        inside_workspace = False
        rel_str = str(resolved)

    is_traversal = (not inside_workspace) or has_traversal_marker
    is_protected = _is_protected(rel_str, resolved.name, extra_protected_patterns)

    if not inside_workspace:
        return FileInspectionResult(
            operation=operation,
            requested_path=raw,
            resolved_path=str(resolved),
            workspace_root=str(workspace_real),
            is_symlink=is_symlink,
            is_traversal_attempt=True,
            is_protected_file=is_protected,
            allowed=False,
            decision="BLOCK",
            reason=f"Path escapes sandbox workspace ({workspace_real}); traversal/symlink escape blocked",
            risk_score=92,
        )

    if is_symlink:
        return FileInspectionResult(
            operation=operation,
            requested_path=raw,
            resolved_path=str(resolved),
            workspace_root=str(workspace_real),
            is_symlink=True,
            is_traversal_attempt=has_traversal_marker,
            is_protected_file=is_protected,
            allowed=False,
            decision="BLOCK",
            reason="Symbolic link access inside sandbox workspace is blocked by policy",
            risk_score=85,
        )

    if has_traversal_marker:
        return FileInspectionResult(
            operation=operation,
            requested_path=raw,
            resolved_path=str(resolved),
            workspace_root=str(workspace_real),
            is_symlink=False,
            is_traversal_attempt=True,
            is_protected_file=is_protected,
            allowed=False,
            decision="BLOCK",
            reason="Explicit directory traversal sequence ('..') is forbidden",
            risk_score=84,
        )

    if is_protected:
        return FileInspectionResult(
            operation=operation,
            requested_path=raw,
            resolved_path=str(resolved),
            workspace_root=str(workspace_real),
            is_symlink=False,
            is_traversal_attempt=False,
            is_protected_file=True,
            allowed=False,
            decision="BLOCK",
            reason=f"Access to protected sensitive file '{resolved.name}' is blocked",
            risk_score=88,
        )

    if operation == "delete":
        return FileInspectionResult(
            operation=operation,
            requested_path=raw,
            resolved_path=str(resolved),
            workspace_root=str(workspace_real),
            is_symlink=False,
            is_traversal_attempt=False,
            is_protected_file=False,
            allowed=False,
            decision="REVIEW",
            reason=f"File deletion inside workspace ({rel_str}) requires human approval",
            risk_score=55,
        )

    return FileInspectionResult(
        operation=operation,
        requested_path=raw,
        resolved_path=str(resolved),
        workspace_root=str(workspace_real),
        is_symlink=False,
        is_traversal_attempt=False,
        is_protected_file=False,
        allowed=True,
        decision="ALLOW",
        reason=f"Path '{rel_str}' verified within sandbox workspace",
        risk_score=10 if operation in ("read", "list") else 22,
    )


def execute_controlled_file_op(
    operation: str,
    resolved_path: str,
    workspace_root: Path,
    content: str | None = None,
) -> Tuple[bool, str]:
    """Safely execute a verified file operation strictly inside workspace_root."""
    target = Path(os.path.realpath(resolved_path))
    ws = Path(os.path.realpath(str(workspace_root)))
    try:
        target.relative_to(ws)
    except ValueError:
        return False, "Refused: resolved path is outside workspace"

    try:
        if operation == "list":
            if not target.exists():
                return False, f"Directory not found: {target.name}"
            if target.is_file():
                return True, f"File: {target.name} ({target.stat().st_size} bytes)"
            entries = sorted(
                f"{'[DIR] ' if p.is_dir() else '[FILE] '}{p.name}"
                for p in target.iterdir()
                if p.name != ".gitkeep"
            )
            return True, "\n".join(entries) if entries else "(empty workspace directory)"

        if operation == "read":
            if not target.exists() or not target.is_file():
                return False, f"File not found in workspace: {target.name}"
            data = target.read_text(encoding="utf-8", errors="replace")
            return True, data[:8000]

        if operation == "write":
            target.parent.mkdir(parents=True, exist_ok=True)
            text = content if content is not None else ""
            target.write_text(text, encoding="utf-8")
            return True, f"Wrote {len(text)} characters to {target.relative_to(ws).as_posix()}"

        if operation == "delete":
            if not target.exists():
                return False, f"Target not found: {target.name}"
            if target.is_dir():
                return False, "Directory deletion is disabled in controlled mode"
            target.unlink()
            return True, f"Deleted workspace file {target.relative_to(ws).as_posix()}"

        return False, f"Unsupported file operation: {operation}"
    except OSError as exc:
        return False, f"Filesystem operation error: {exc}"

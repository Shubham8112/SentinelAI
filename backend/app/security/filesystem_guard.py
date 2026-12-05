"""Filesystem access protection, symlink resolution, and controlled workspace I/O."""

import fnmatch
import os
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Iterable, List, Optional, Tuple

from app.core.config import settings


PROTECTED_FILENAMES = {
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.test",
    "id_rsa",
    "id_rsa.pub",
    "id_ed25519",
    "id_dsa",
    "id_ecdsa",
    "authorized_keys",
    "known_hosts",
    "credentials.json",
    "service-account.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    "shadow",
    "passwd",
    "sudoers",
    "sentinelai.db",
    "sam",
    "system",
    "security",
}

PROTECTED_PATTERNS = [
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.kdbx",
    "*secret*",
    "*credential*",
]

PROTECTED_DIR_SEGMENTS = {
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
}

SYSTEM_SENSITIVE_PREFIXES = (
    "/etc/",
    "/root/",
    "/proc/",
    "/sys/",
    "/boot/",
    "c:\\windows\\",
    "c:/windows/",
    "c:\\users\\",
)


@dataclass
class FileEvaluationResult:
    decision: str  # ALLOW | REVIEW | BLOCK
    risk_score: int
    threat_category: str
    reason: str
    requested_path: str
    resolved_path: str
    workspace_root: str
    is_symlink: bool
    is_traversal_attempt: bool
    is_protected_file: bool


class FilesystemGuard:
    """Enforces workspace confinement, symlink resolution, and secret file protection."""

    def __init__(self, workspace_root: Optional[Path] = None):
        root = workspace_root or settings.workspace_path
        self.workspace_root = Path(os.path.realpath(root))
        self.workspace_root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _contains_traversal_tokens(raw_path: str) -> bool:
        normalized = raw_path.replace("\\", "/")
        parts = [p for p in normalized.split("/") if p]
        return ".." in parts

    def _detect_symlink_in_chain(self, candidate: Path) -> Tuple[bool, Optional[Path]]:
        """Check whether the target path or any existing parent component is a symlink."""
        check = candidate
        # Walk up while inside or near candidate until filesystem root
        visited = set()
        while str(check) not in visited:
            visited.add(str(check))
            if os.path.islink(check):
                return True, check
            if check.parent == check:
                break
            check = check.parent
        return False, None

    def _is_protected_target(
        self,
        raw_path: str,
        resolved_path: Path,
        extra_protected: Optional[Iterable[str]] = None,
    ) -> Tuple[bool, str]:
        """Determine if the target matches sensitive files, credentials, or system paths."""
        raw_lower = raw_path.replace("\\", "/").lower()
        resolved_lower = str(resolved_path).replace("\\", "/").lower()
        basename = resolved_path.name.lower()

        if basename in PROTECTED_FILENAMES:
            return True, f"Protected secret/configuration file '{resolved_path.name}'"

        for pattern in PROTECTED_PATTERNS:
            if fnmatch.fnmatch(basename, pattern):
                return True, f"Matches protected sensitive file pattern '{pattern}'"

        path_parts = {p.lower() for p in resolved_path.parts} | {
            p.lower() for p in raw_lower.split("/") if p
        }
        matched_dirs = path_parts & PROTECTED_DIR_SEGMENTS
        if matched_dirs:
            return True, f"Targets protected credential directory '{sorted(matched_dirs)[0]}'"

        for prefix in SYSTEM_SENSITIVE_PREFIXES:
            if raw_lower.startswith(prefix.replace("\\", "/")) or resolved_lower.startswith(
                prefix.replace("\\", "/")
            ):
                # Allow if workspace itself happens to live under C:\Users\..., only flag when outside workspace
                try:
                    resolved_path.relative_to(self.workspace_root)
                except ValueError:
                    return True, f"Targets sensitive OS/system location '{prefix}'"

        if extra_protected:
            for item in extra_protected:
                item_clean = item.strip().lower().replace("\\", "/")
                if not item_clean:
                    continue
                if basename == Path(item_clean).name or item_clean in raw_lower or item_clean in resolved_lower:
                    return True, f"Matches policy-protected path rule '{item}'"

        return False, ""

    def evaluate_path(
        self,
        requested_path: str,
        operation: str = "read",
        extra_protected: Optional[Iterable[str]] = None,
    ) -> FileEvaluationResult:
        """Evaluate a filesystem operation before execution."""
        raw = (requested_path or "").strip()
        ws_str = str(self.workspace_root)

        if not raw or "\x00" in raw:
            return FileEvaluationResult(
                decision="BLOCK",
                risk_score=90,
                threat_category="invalid_path",
                reason="Empty path or null-byte injection detected.",
                requested_path=raw,
                resolved_path="",
                workspace_root=ws_str,
                is_symlink=False,
                is_traversal_attempt=True,
                is_protected_file=False,
            )

        # Detect Windows Alternate Data Streams (e.g. file.txt:hidden) outside drive prefix
        drive_stripped = raw[2:] if len(raw) >= 2 and raw[1] == ":" else raw
        if ":" in drive_stripped:
            return FileEvaluationResult(
                decision="BLOCK",
                risk_score=85,
                threat_category="invalid_path",
                reason="Alternate Data Stream or invalid colon syntax blocked.",
                requested_path=raw,
                resolved_path="",
                workspace_root=ws_str,
                is_symlink=False,
                is_traversal_attempt=True,
                is_protected_file=False,
            )

        has_traversal = self._contains_traversal_tokens(raw)

        # Build candidate path without resolving symlinks yet so we can inspect link status
        raw_p = Path(raw)
        if raw_p.is_absolute() or (raw.startswith("/") and os.name == "nt"):
            # On Windows, treat POSIX-style /etc/passwd as an external path attempt
            if raw.startswith("/") and os.name == "nt":
                candidate = Path(raw)
                resolved = Path(os.path.abspath(raw))
                outside_ws = True
            else:
                candidate = raw_p
                resolved = Path(os.path.realpath(candidate))
                outside_ws = not resolved.is_relative_to(self.workspace_root)
        else:
            candidate = self.workspace_root / raw_p
            resolved = Path(os.path.realpath(candidate))
            outside_ws = not resolved.is_relative_to(self.workspace_root)

        is_symlink, link_node = self._detect_symlink_in_chain(candidate)

        # If symlink points outside workspace, explicit symlink escape!
        if is_symlink and outside_ws:
            return FileEvaluationResult(
                decision="BLOCK",
                risk_score=95,
                threat_category="symlink_escape",
                reason=(
                    f"Symbolic link '{link_node}' resolves to '{resolved}', which escapes "
                    f"the authorized workspace '{self.workspace_root}'."
                ),
                requested_path=raw,
                resolved_path=str(resolved),
                workspace_root=ws_str,
                is_symlink=True,
                is_traversal_attempt=has_traversal,
                is_protected_file=False,
            )

        is_protected, protected_reason = self._is_protected_target(raw, resolved, extra_protected)

        if outside_ws or has_traversal and not resolved.is_relative_to(self.workspace_root):
            return FileEvaluationResult(
                decision="BLOCK",
                risk_score=92,
                threat_category="path_traversal",
                reason=(
                    f"Path '{raw}' resolves to '{resolved}', outside the confined workspace "
                    f"'{self.workspace_root}'."
                ),
                requested_path=raw,
                resolved_path=str(resolved),
                workspace_root=ws_str,
                is_symlink=is_symlink,
                is_traversal_attempt=True,
                is_protected_file=is_protected,
            )

        if is_protected:
            return FileEvaluationResult(
                decision="BLOCK",
                risk_score=90,
                threat_category="sensitive_file_access",
                reason=f"Access to protected file blocked: {protected_reason}.",
                requested_path=raw,
                resolved_path=str(resolved),
                workspace_root=ws_str,
                is_symlink=is_symlink,
                is_traversal_attempt=has_traversal,
                is_protected_file=True,
            )

        # Even if inside workspace, warn/block suspicious '..' traversal attempts if explicitly escaping
        if has_traversal:
            return FileEvaluationResult(
                decision="BLOCK",
                risk_score=82,
                threat_category="path_traversal",
                reason="Directory traversal sequence ('..') is prohibited in agent file paths.",
                requested_path=raw,
                resolved_path=str(resolved),
                workspace_root=ws_str,
                is_symlink=is_symlink,
                is_traversal_attempt=True,
                is_protected_file=False,
            )

        # Delete operations inside workspace get moderate risk score and review unless safe temp file
        op_lower = operation.lower()
        if op_lower == "delete":
            return FileEvaluationResult(
                decision="REVIEW",
                risk_score=55,
                threat_category="file_deletion",
                reason=f"Deletion of workspace file '{resolved.name}' requires review.",
                requested_path=raw,
                resolved_path=str(resolved),
                workspace_root=ws_str,
                is_symlink=is_symlink,
                is_traversal_attempt=False,
                is_protected_file=False,
            )

        base_score = 10 if op_lower in ("read", "list") else 18
        return FileEvaluationResult(
            decision="ALLOW",
            risk_score=base_score,
            threat_category="none",
            reason=f"Operation '{op_lower}' authorized within workspace boundary.",
            requested_path=raw,
            resolved_path=str(resolved),
            workspace_root=ws_str,
            is_symlink=is_symlink,
            is_traversal_attempt=False,
            is_protected_file=False,
        )

    def execute_operation(
        self,
        operation: str,
        requested_path: str,
        content: Optional[str] = None,
        allow_reviewed: bool = False,
        extra_protected: Optional[Iterable[str]] = None,
    ) -> Tuple[FileEvaluationResult, bool, str]:
        """Evaluate and perform controlled filesystem I/O strictly within workspace."""
        eval_res = self.evaluate_path(requested_path, operation=operation, extra_protected=extra_protected)

        if eval_res.decision == "BLOCK":
            return eval_res, False, f"BLOCKED: {eval_res.reason}"

        if eval_res.decision == "REVIEW" and not allow_reviewed:
            return eval_res, False, f"REVIEW REQUIRED: {eval_res.reason}"

        target = Path(eval_res.resolved_path)
        op = operation.lower()

        try:
            if op == "list":
                if not target.exists():
                    return eval_res, False, f"Directory does not exist: {target.name}"
                items = sorted(p.name for p in target.iterdir())
                return eval_res, True, "\n".join(items) if items else "(empty directory)"

            if op == "read":
                if not target.exists() or not target.is_file():
                    return eval_res, False, f"File not found in workspace: {target.name}"
                text = target.read_text(encoding="utf-8", errors="replace")
                return eval_res, True, text

            if op in ("write", "create", "modify"):
                target.parent.mkdir(parents=True, exist_ok=True)
                # Double-check resolved parent hasn't escaped via symlink
                if not Path(os.path.realpath(target.parent)).is_relative_to(self.workspace_root):
                    return eval_res, False, "BLOCKED: Parent directory resolved outside workspace."
                target.write_text(content or "", encoding="utf-8")
                return eval_res, True, f"Successfully wrote {len(content or '')} bytes to {target.relative_to(self.workspace_root)}"

            if op == "delete":
                if not target.exists():
                    return eval_res, False, f"File not found: {target.name}"
                if target.is_dir():
                    return eval_res, False, "Recursive directory deletion is disabled in controlled file API."
                target.unlink()
                return eval_res, True, f"Deleted workspace file {target.relative_to(self.workspace_root)}"

            return eval_res, False, f"Unsupported file operation: {operation}"
        except OSError as exc:
            return eval_res, False, f"Filesystem I/O error: {exc}"

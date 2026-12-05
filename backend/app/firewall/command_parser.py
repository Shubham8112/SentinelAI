"""Structured command parser that avoids unrestricted shell execution."""

import os
import re
import shlex
from dataclasses import dataclass
from typing import List
from urllib.parse import urlparse


SHELL_METACHARACTERS = (";", "&&", "||", "|", "`", "$(", "${", ">>", ">", "<", "\n", "\r")
URL_PATTERN = re.compile(r"https?://[^\s'\"]+", re.IGNORECASE)


@dataclass
class ParsedCommand:
    raw_command: str
    executable: str
    normalized_executable: str
    args: List[str]
    tokens: List[str]
    has_shell_metacharacters: bool
    metacharacters_found: List[str]
    candidate_paths: List[str]
    urls_found: List[str]
    inferred_permissions: List[str]
    parse_error: str | None = None


def _looks_like_path(token: str) -> bool:
    if not token or token.startswith("-"):
        return False
    if URL_PATTERN.match(token):
        return False
    if any(sep in token for sep in ("/", "\\", "..")) or token.startswith("."):
        return True
    if any(
        token.lower().endswith(ext)
        for ext in (".env", ".key", ".pem", ".db", ".json", ".py", ".js", ".jsx", ".ts", ".tsx", ".sh", ".ps1", ".bat")
    ):
        return True
    return False


def parse_structured_command(
    command: str,
    explicit_args: List[str] | None = None,
) -> ParsedCommand:
    """
    Parse a command string and optional explicit argument list into structured tokens
    without invoking a shell.
    """
    raw = (command or "").strip()
    meta_found = [m for m in SHELL_METACHARACTERS if m in raw]

    if explicit_args:
        for arg in explicit_args:
            for m in SHELL_METACHARACTERS:
                if m in arg and m not in meta_found:
                    meta_found.append(m)

    parse_error = None
    if explicit_args is not None and len(explicit_args) > 0:
        # Command may still have sub-tokens like "npm install" or just executable "npm"
        try:
            cmd_parts = shlex.split(raw, posix=(os.name != "nt")) if raw else []
        except ValueError as exc:
            cmd_parts = raw.split()
            parse_error = str(exc)
        tokens = cmd_parts + list(explicit_args)
    else:
        try:
            tokens = shlex.split(raw, posix=(os.name != "nt")) if raw else []
        except ValueError as exc:
            tokens = raw.split()
            parse_error = str(exc)

    executable = tokens[0] if tokens else ""
    base_exe = os.path.basename(executable.replace("\\", "/")).lower()
    if base_exe.endswith(".exe"):
        base_exe = base_exe[:-4]

    args = tokens[1:] if len(tokens) > 1 else []
    full_text = " ".join(tokens)
    urls = URL_PATTERN.findall(full_text)
    candidate_paths = [tok for tok in args if _looks_like_path(tok)]

    inferred_perms: List[str] = []
    if base_exe in ("npm", "pip", "pip3", "yarn", "pnpm") and any(
        a in ("install", "i", "add", "uninstall") for a in args
    ):
        inferred_perms.append("package_install")
    if urls or base_exe in ("curl", "wget", "iwr", "invoke-webrequest", "ssh", "scp", "nc", "ncat"):
        inferred_perms.append("network")
    if base_exe in ("rm", "rmdir", "del", "rd", "mv", "cp", "touch", "mkdir", "chmod", "chown"):
        inferred_perms.append("filesystem_write")
    if base_exe in ("sudo", "su", "runas", "doas", "pkexec", "gsudo"):
        inferred_perms.append("elevated")
    if not inferred_perms:
        inferred_perms.append("process_exec")

    return ParsedCommand(
        raw_command=raw,
        executable=executable,
        normalized_executable=base_exe,
        args=args,
        tokens=tokens,
        has_shell_metacharacters=len(meta_found) > 0,
        metacharacters_found=meta_found,
        candidate_paths=candidate_paths,
        urls_found=urls,
        inferred_permissions=inferred_perms,
        parse_error=parse_error,
    )

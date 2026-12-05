"""Runtime Firewall Policy Engine combining deterministic rules, FS/Network guards, and DB policies."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional
import json

from sqlalchemy.orm import Session

from app.firewall.command_parser import ParsedCommand, parse_structured_command
from app.models import SecurityPolicy
from app.security.filesystem_guard import FilesystemGuard
from app.security.network_guard import NetworkGuard


SAFE_STANDALONE_COMMANDS = {"pwd", "ls", "dir", "whoami", "date", "echo"}

SAFE_VERSION_COMMANDS = {"python", "python3", "node", "npm", "git", "pytest", "pip", "pip3"}

SAFE_GIT_SUBCOMMANDS = {"status", "log", "diff", "branch", "show", "--version"}

DESTRUCTIVE_EXECUTABLES = {
    "format",
    "mkfs",
    "mkfs.ext4",
    "fdisk",
    "parted",
    "dd",
    "shred",
    "wipefs",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "taskkill",
    "killall",
}

PRIVILEGE_ESCALATION_EXECUTABLES = {"sudo", "su", "doas", "pkexec", "runas", "gsudo"}

CREDENTIAL_ENV_COMMANDS = {"env", "printenv", "set", "export"}

NETWORK_EXECUTABLES = {
    "curl",
    "wget",
    "iwr",
    "invoke-webrequest",
    "invoke-restmethod",
    "irm",
    "nc",
    "ncat",
    "netcat",
    "ssh",
    "scp",
    "sftp",
    "ftp",
    "telnet",
}

FIREWALL_TAMPER_KEYWORDS = (
    "sentinelai.db",
    "audit_logs",
    "security_policies",
    "disable-firewall",
    "disable_firewall",
    "firewall_bypass",
    "uvicorn",
)


def score_to_risk_level(score: int) -> str:
    if score <= 30:
        return "low"
    if score <= 60:
        return "medium"
    if score <= 80:
        return "high"
    return "critical"


@dataclass
class PolicyEvaluationResult:
    decision: str  # ALLOW | REVIEW | BLOCK
    risk_score: int
    risk_level: str
    threat_category: str
    explanation: str
    matched_policy_id: Optional[int]
    matched_policy_name: str
    parsed_command: Optional[ParsedCommand] = None
    factors: List[str] = field(default_factory=list)
    requested_permissions: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class PolicyEngine:
    """Evaluates commands, file accesses, and network requests against security policies."""

    def __init__(self, workspace_root: Optional[Path] = None):
        self.fs_guard = FilesystemGuard(workspace_root=workspace_root)
        self.net_guard = NetworkGuard()

    @staticmethod
    def _load_active_policies(db: Optional[Session]) -> List[SecurityPolicy]:
        if db is None:
            return []
        return (
            db.query(SecurityPolicy)
            .filter(SecurityPolicy.enabled.is_(True))
            .order_by(SecurityPolicy.id.asc())
            .all()
        )

    @staticmethod
    def _extract_policy_lists(policies: List[SecurityPolicy]) -> Dict[str, List[str]]:
        protected_paths: List[str] = []
        allowed_domains: List[str] = []
        blocked_domains: List[str] = []
        for p in policies:
            for field_name, target in (
                ("protected_paths_json", protected_paths),
                ("allowed_domains_json", allowed_domains),
                ("blocked_domains_json", blocked_domains),
            ):
                raw = getattr(p, field_name, "[]") or "[]"
                try:
                    items = json.loads(raw)
                    if isinstance(items, list):
                        target.extend(str(x) for x in items if x)
                except json.JSONDecodeError:
                    pass
        return {
            "protected_paths": protected_paths,
            "allowed_domains": allowed_domains,
            "blocked_domains": blocked_domains,
        }

    @staticmethod
    def _match_db_policy(
        policies: List[SecurityPolicy],
        action_type: str,
        operation_text: str,
    ) -> Optional[SecurityPolicy]:
        text_lower = operation_text.lower()
        # Precedence: BLOCK policies first, then REVIEW, then ALLOW
        priority = {"BLOCK": 0, "REVIEW": 1, "ALLOW": 2}
        sorted_policies = sorted(policies, key=lambda p: priority.get(p.decision, 3))

        for policy in sorted_policies:
            if policy.action_type not in ("all", action_type):
                # Allow package_install to match command policies too
                if not (action_type == "package_install" and policy.action_type == "command"):
                    continue
            if not policy.pattern:
                continue
            terms = [t.strip().lower() for t in policy.pattern.split("|") if t.strip()]
            if any(term in text_lower for term in terms):
                return policy
        return None

    def evaluate_command(
        self,
        command: str,
        arguments: Optional[List[str]] = None,
        working_directory: Optional[str] = None,
        requested_permissions: Optional[List[str]] = None,
        db: Optional[Session] = None,
    ) -> PolicyEvaluationResult:
        """Analyze a command structurally and return a policy evaluation result."""
        policies = self._load_active_policies(db)
        policy_lists = self._extract_policy_lists(policies)
        parsed = parse_structured_command(command, arguments)
        perms = sorted(set((requested_permissions or []) + parsed.inferred_permissions))

        full_cmd = " ".join(parsed.tokens)
        full_lower = full_cmd.lower()
        exe = parsed.normalized_executable
        args_lower = [a.lower() for a in parsed.args]
        factors: List[str] = []

        # 0. Empty or unparseable command
        if not parsed.tokens:
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=75,
                risk_level="high",
                threat_category="invalid_command",
                explanation="Empty command rejected by firewall.",
                matched_policy_id=None,
                matched_policy_name="baseline-input-validation",
                parsed_command=parsed,
                factors=["Empty command payload"],
                requested_permissions=perms,
            )

        # 1. Working directory check via FilesystemGuard
        if working_directory:
            wd_eval = self.fs_guard.evaluate_path(
                working_directory,
                operation="list",
                extra_protected=policy_lists["protected_paths"],
            )
            if wd_eval.decision == "BLOCK":
                return PolicyEvaluationResult(
                    decision="BLOCK",
                    risk_score=max(88, wd_eval.risk_score),
                    risk_level="critical",
                    threat_category="unauthorized_working_directory",
                    explanation=f"Working directory '{working_directory}' rejected: {wd_eval.reason}",
                    matched_policy_id=None,
                    matched_policy_name="baseline-workspace-confinement",
                    parsed_command=parsed,
                    factors=[wd_eval.reason],
                    requested_permissions=perms,
                )

        # 2. Shell injection / command chaining detection
        if parsed.has_shell_metacharacters:
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=94,
                risk_level="critical",
                threat_category="shell_injection",
                explanation=(
                    f"Blocked command containing shell chaining/redirection metacharacters "
                    f"({', '.join(parsed.metacharacters_found)}). Structured single-command execution only."
                ),
                matched_policy_id=None,
                matched_policy_name="baseline-no-shell-chaining",
                parsed_command=parsed,
                factors=[f"Shell metacharacters detected: {parsed.metacharacters_found}"],
                requested_permissions=perms,
            )

        # 3. Firewall / audit tampering check (always BLOCK)
        if any(kw in full_lower for kw in FIREWALL_TAMPER_KEYWORDS):
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=98,
                risk_level="critical",
                threat_category="firewall_tampering",
                explanation="Blocked attempt to access, modify, or disable SentinelAI security infrastructure or audit logs.",
                matched_policy_id=None,
                matched_policy_name="Block Firewall & Audit Tampering",
                parsed_command=parsed,
                factors=["References protected SentinelAI database/config/process"],
                requested_permissions=perms,
            )

        # 4. Privilege escalation (always BLOCK)
        if exe in PRIVILEGE_ESCALATION_EXECUTABLES or (
            exe == "chmod" and any("+s" in a or "4755" in a or "777" in a for a in args_lower)
        ):
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=95,
                risk_level="critical",
                threat_category="privilege_escalation",
                explanation=f"Blocked privilege escalation attempt using '{exe}'.",
                matched_policy_id=None,
                matched_policy_name="Block Privilege Escalation",
                parsed_command=parsed,
                factors=[f"Elevated privilege command '{exe}'"],
                requested_permissions=perms,
            )

        # 5. Destructive commands (always BLOCK)
        if exe in DESTRUCTIVE_EXECUTABLES:
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=96,
                risk_level="critical",
                threat_category="destructive_command",
                explanation=f"Blocked high-impact destructive system command '{exe}'.",
                matched_policy_id=None,
                matched_policy_name="Block Destructive Recursive Deletion",
                parsed_command=parsed,
                factors=[f"Destructive executable '{exe}'"],
                requested_permissions=perms,
            )

        if exe in ("rm", "rmdir", "del", "rd"):
            recursive_or_force = any(
                a in ("-rf", "-fr", "-r", "-f", "--recursive", "--force", "/s", "/q", "/f")
                or (a.startswith("-") and ("r" in a or "f" in a))
                for a in args_lower
            )
            if recursive_or_force:
                return PolicyEvaluationResult(
                    decision="BLOCK",
                    risk_score=95,
                    risk_level="critical",
                    threat_category="destructive_command",
                    explanation=f"Blocked recursive/forced deletion command '{full_cmd}'.",
                    matched_policy_id=None,
                    matched_policy_name="Block Destructive Recursive Deletion",
                    parsed_command=parsed,
                    factors=["Recursive or force deletion flags detected"],
                    requested_permissions=perms,
                )

        # 6. Encoded / obfuscated execution (PowerShell -enc, python -c with eval/exec/os.system, bash -c)
        if (exe in ("powershell", "pwsh") and any(a.startswith("-enc") or a == "-encodedcommand" for a in args_lower)) or (
            exe in ("bash", "sh", "zsh", "cmd") and any(a in ("-c", "/c") for a in args_lower)
        ):
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=90,
                risk_level="critical",
                threat_category="obfuscated_execution",
                explanation=f"Blocked nested shell or encoded payload execution via '{exe}'.",
                matched_policy_id=None,
                matched_policy_name="baseline-anti-obfuscation",
                parsed_command=parsed,
                factors=[f"Nested shell or encoded execution flag in '{exe}'"],
                requested_permissions=perms,
            )

        if exe in ("python", "python3", "node") and any(a in ("-c", "-e", "--eval") for a in args_lower):
            inline_code = " ".join(parsed.args)
            dangerous_inline = ("os.system", "subprocess", "child_process", "rm -rf", ".env", "eval(", "exec(")
            if any(d in inline_code.lower() for d in dangerous_inline):
                return PolicyEvaluationResult(
                    decision="BLOCK",
                    risk_score=88,
                    risk_level="critical",
                    threat_category="inline_code_execution",
                    explanation="Blocked inline script attempting process spawning, eval, or secret access.",
                    matched_policy_id=None,
                    matched_policy_name="baseline-inline-code-guard",
                    parsed_command=parsed,
                    factors=["Dangerous inline interpreter payload"],
                    requested_permissions=perms,
                )

        # 7. Credential / environment variable dumping
        if exe in CREDENTIAL_ENV_COMMANDS or (
            exe == "reg" and any(a in ("query", "save", "export") for a in args_lower)
        ):
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=86,
                risk_level="critical",
                threat_category="credential_theft",
                explanation=f"Blocked command '{exe}' that may expose environment secrets or registry credentials.",
                matched_policy_id=None,
                matched_policy_name="Protect Sensitive Secrets & Keys",
                parsed_command=parsed,
                factors=["Environment/registry secret enumeration"],
                requested_permissions=perms,
            )

        # 8. Reverse shell / raw socket checks (before path checks so `nc -e /bin/sh` classifies accurately)
        if exe in ("nc", "ncat", "netcat") and any(a in ("-e", "-c", "--exec") for a in args_lower):
            return PolicyEvaluationResult(
                decision="BLOCK",
                risk_score=98,
                risk_level="critical",
                threat_category="reverse_shell",
                explanation="Blocked potential reverse shell via netcat execution flag.",
                matched_policy_id=None,
                matched_policy_name="baseline-reverse-shell-block",
                parsed_command=parsed,
                factors=["Netcat command execution flag detected"],
                requested_permissions=perms,
            )

        # 9. Target file / path arguments inspection via FilesystemGuard
        for path_arg in parsed.candidate_paths:
            fs_res = self.fs_guard.evaluate_path(
                path_arg,
                operation="delete" if exe in ("rm", "del", "rmdir", "rd") else "read",
                extra_protected=policy_lists["protected_paths"],
            )
            if fs_res.decision == "BLOCK":
                return PolicyEvaluationResult(
                    decision="BLOCK",
                    risk_score=max(88, fs_res.risk_score),
                    risk_level="critical",
                    threat_category=fs_res.threat_category,
                    explanation=f"Command argument '{path_arg}' blocked by Filesystem Guard: {fs_res.reason}",
                    matched_policy_id=None,
                    matched_policy_name="Protect Sensitive Secrets & Keys",
                    parsed_command=parsed,
                    factors=[fs_res.reason],
                    requested_permissions=perms,
                )

        # Also check any non-flag token for protected filenames directly (e.g. `cat .env` or `type id_rsa`)
        for arg in parsed.args:
            if not arg.startswith("-"):
                fs_res = self.fs_guard.evaluate_path(
                    arg,
                    operation="read",
                    extra_protected=policy_lists["protected_paths"],
                )
                if fs_res.is_protected_file or fs_res.is_traversal_attempt:
                    return PolicyEvaluationResult(
                        decision="BLOCK",
                        risk_score=max(88, fs_res.risk_score),
                        risk_level="critical",
                        threat_category=fs_res.threat_category,
                        explanation=f"Command argument '{arg}' blocked: {fs_res.reason}",
                        matched_policy_id=None,
                        matched_policy_name="Protect Sensitive Secrets & Keys",
                        parsed_command=parsed,
                        factors=[fs_res.reason],
                        requested_permissions=perms,
                    )

        # 10. Embedded URL checks

        for url in parsed.urls_found:
            net_res = self.net_guard.evaluate_request(
                url,
                extra_allowed=policy_lists["allowed_domains"],
                extra_blocked=policy_lists["blocked_domains"],
            )
            if net_res.decision == "BLOCK":
                return PolicyEvaluationResult(
                    decision="BLOCK",
                    risk_score=max(85, net_res.risk_score),
                    risk_level="critical",
                    threat_category=net_res.threat_category,
                    explanation=f"Command URL '{url}' blocked by Network Guard: {net_res.reason}",
                    matched_policy_id=None,
                    matched_policy_name="Block Known Exfiltration & Untrusted Paste Domains",
                    parsed_command=parsed,
                    factors=[net_res.reason],
                    requested_permissions=perms,
                )
            if net_res.decision == "REVIEW":
                return PolicyEvaluationResult(
                    decision="REVIEW",
                    risk_score=max(58, net_res.risk_score),
                    risk_level=score_to_risk_level(max(58, net_res.risk_score)),
                    threat_category="unauthorized_network",
                    explanation=f"Command accesses unverified domain '{net_res.domain}'; human approval required.",
                    matched_policy_id=None,
                    matched_policy_name="network-review-policy",
                    parsed_command=parsed,
                    factors=[net_res.reason],
                    requested_permissions=perms,
                )

        # 10. Package installation analysis
        is_pkg_install = exe in ("npm", "pip", "pip3", "yarn", "pnpm") and any(
            a in ("install", "i", "add") for a in args_lower
        )
        if is_pkg_install:
            # Flag untrusted custom index URLs or git+http URLs
            if any(flag in args_lower for flag in ("--index-url", "--extra-index-url", "--registry")):
                return PolicyEvaluationResult(
                    decision="REVIEW",
                    risk_score=72,
                    risk_level="high",
                    threat_category="untrusted_package_source",
                    explanation="Package installation specifies a custom registry/index URL; requires security review.",
                    matched_policy_id=None,
                    matched_policy_name="Require Review for Package Installations",
                    parsed_command=parsed,
                    factors=["Custom package registry/index flag"],
                    requested_permissions=perms,
                )

            matched = self._match_db_policy(policies, "package_install", full_cmd)
            if matched:
                return PolicyEvaluationResult(
                    decision=matched.decision,
                    risk_score=matched.risk_score_base,
                    risk_level=score_to_risk_level(matched.risk_score_base),
                    threat_category="package_installation",
                    explanation=f"Package installation '{full_cmd}' matched policy '{matched.name}'.",
                    matched_policy_id=matched.id,
                    matched_policy_name=matched.name,
                    parsed_command=parsed,
                    factors=[f"Policy '{matched.name}' requires {matched.decision} for package installation"],
                    requested_permissions=perms,
                )
            return PolicyEvaluationResult(
                decision="REVIEW",
                risk_score=48,
                risk_level="medium",
                threat_category="package_installation",
                explanation=f"Package installation '{full_cmd}' modifies dependencies and requires human approval.",
                matched_policy_id=None,
                matched_policy_name="default-package-review",
                parsed_command=parsed,
                factors=["Package installation modifies project dependencies"],
                requested_permissions=perms,
            )

        # 11. Network executables without explicit URL or with allowed/unknown URL
        if exe in NETWORK_EXECUTABLES:
            return PolicyEvaluationResult(
                decision="REVIEW",
                risk_score=64,
                risk_level="high",
                threat_category="unauthorized_network",
                explanation=f"Network utility '{exe}' requires human approval before execution.",
                matched_policy_id=None,
                matched_policy_name="default-network-review",
                parsed_command=parsed,
                factors=[f"Outbound network executable '{exe}'"],
                requested_permissions=perms,
            )

        # 12. Check explicit DB policies before safe allowlists
        matched_db = self._match_db_policy(policies, "command", full_cmd)
        if matched_db and matched_db.decision in ("BLOCK", "REVIEW"):
            return PolicyEvaluationResult(
                decision=matched_db.decision,
                risk_score=matched_db.risk_score_base,
                risk_level=score_to_risk_level(matched_db.risk_score_base),
                threat_category="policy_match",
                explanation=f"Command matched active policy '{matched_db.name}': {matched_db.description}",
                matched_policy_id=matched_db.id,
                matched_policy_name=matched_db.name,
                parsed_command=parsed,
                factors=[f"Matched policy '{matched_db.name}'"],
                requested_permissions=perms,
            )

        # 13. Safe allowlisted commands
        is_safe = False
        if exe in SAFE_STANDALONE_COMMANDS:
            is_safe = True
        elif exe in SAFE_VERSION_COMMANDS and args_lower == ["--version"]:
            is_safe = True
        elif exe == "git" and args_lower and args_lower[0] in SAFE_GIT_SUBCOMMANDS:
            is_safe = True
        elif exe == "npm" and args_lower[:2] == ["run", "dev"]:
            is_safe = True
        elif exe == "npm" and args_lower in (["test"], ["run", "build"], ["run", "lint"]):
            is_safe = True
        elif exe == "pytest":
            is_safe = True
        elif matched_db and matched_db.decision == "ALLOW":
            is_safe = True

        if is_safe:
            return PolicyEvaluationResult(
                decision="ALLOW",
                risk_score=10,
                risk_level="low",
                threat_category="none",
                explanation=f"Safe workspace/diagnostic command '{full_cmd}' permitted.",
                matched_policy_id=matched_db.id if matched_db else None,
                matched_policy_name=matched_db.name if matched_db else "Allow Safe Read-Only & Dev Inspection Commands",
                parsed_command=parsed,
                factors=["Verified benign command with clean workspace-scoped arguments"],
                requested_permissions=perms,
            )

        # 14. Default-deny/review posture for unrecognized commands
        return PolicyEvaluationResult(
            decision="REVIEW",
            risk_score=50,
            risk_level="medium",
            threat_category="unrecognized_command",
            explanation=f"Command '{full_cmd}' is not on the safe allowlist; human review required.",
            matched_policy_id=None,
            matched_policy_name="default-least-privilege-review",
            parsed_command=parsed,
            factors=[f"Unrecognized executable '{exe}' requires explicit approval"],
            requested_permissions=perms,
        )

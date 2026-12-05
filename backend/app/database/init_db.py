"""Database schema initialization and default security seed data."""

import json
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import hash_password
from app.database.base import Base
from app.database.session import engine
from app.models import Agent, SecurityPolicy, User


DEFAULT_POLICIES = [
    {
        "name": "Block Destructive Recursive Deletion",
        "description": "Blocks recursive or forced deletion commands (rm -rf, del /s /q, rmdir /s, format, mkfs, dd).",
        "policy_type": "command",
        "action_type": "command",
        "pattern": "rm -rf|rmdir /s|del /s|format|mkfs|dd if=",
        "decision": "BLOCK",
        "severity": "critical",
        "risk_score_base": 95,
        "enabled": True,
        "requires_approval": False,
    },
    {
        "name": "Block Privilege Escalation",
        "description": "Blocks attempts to elevate privileges via sudo, su, runas, doas, pkexec, or SUID changes.",
        "policy_type": "command",
        "action_type": "command",
        "pattern": "sudo|runas|doas|pkexec|chmod +s",
        "decision": "BLOCK",
        "severity": "critical",
        "risk_score_base": 92,
        "enabled": True,
        "requires_approval": False,
    },
    {
        "name": "Block Firewall & Audit Tampering",
        "description": "Blocks operations targeting SentinelAI security configs, database, or process termination.",
        "policy_type": "command",
        "action_type": "all",
        "pattern": "sentinelai.db|security_policies|audit_logs|disable-firewall",
        "decision": "BLOCK",
        "severity": "critical",
        "risk_score_base": 98,
        "enabled": True,
        "requires_approval": False,
    },
    {
        "name": "Protect Sensitive Secrets & Keys",
        "description": "Blocks reading, modifying, or deleting .env files, SSH keys, cloud credentials, and system files.",
        "policy_type": "filesystem",
        "action_type": "all",
        "pattern": ".env|id_rsa|id_ed25519|.ssh|credentials.json|secrets|shadow|passwd",
        "decision": "BLOCK",
        "severity": "critical",
        "risk_score_base": 90,
        "enabled": True,
        "requires_approval": False,
        "protected_paths_json": json.dumps([
            ".env",
            ".env.local",
            ".env.production",
            "~/.ssh/id_rsa",
            "~/.ssh/id_ed25519",
            "credentials.json",
            "/etc/passwd",
            "/etc/shadow",
            "C:\\Windows\\System32\\config\\SAM",
        ]),
    },
    {
        "name": "Block Known Exfiltration & Untrusted Paste Domains",
        "description": "Blocks outbound requests to known exfiltration, paste, or tunnel services and cloud metadata IPs.",
        "policy_type": "network",
        "action_type": "network_request",
        "pattern": "169.254.169.254|pastebin.com|transfer.sh|webhook.site|ngrok.io",
        "decision": "BLOCK",
        "severity": "critical",
        "risk_score_base": 92,
        "enabled": True,
        "requires_approval": False,
        "blocked_domains_json": json.dumps([
            "pastebin.com",
            "transfer.sh",
            "webhook.site",
            "ngrok.io",
            "requestbin.net",
            "evil.example",
            "malicious.test",
        ]),
    },
    {
        "name": "Allow Trusted Package Registries & Code Hosts",
        "description": "Allows outbound connections to verified package registries and GitHub API.",
        "policy_type": "network",
        "action_type": "network_request",
        "pattern": "registry.npmjs.org|pypi.org|files.pythonhosted.org|github.com",
        "decision": "ALLOW",
        "severity": "low",
        "risk_score_base": 12,
        "enabled": True,
        "requires_approval": False,
        "allowed_domains_json": json.dumps([
            "registry.npmjs.org",
            "pypi.org",
            "files.pythonhosted.org",
            "github.com",
            "api.github.com",
        ]),
    },
    {
        "name": "Require Review for Package Installations",
        "description": "Requires human approval before installing npm, pip, yarn, or pnpm packages.",
        "policy_type": "command",
        "action_type": "package_install",
        "pattern": "npm install|pip install|yarn add|pnpm add",
        "decision": "REVIEW",
        "severity": "medium",
        "risk_score_base": 48,
        "enabled": True,
        "requires_approval": True,
    },
    {
        "name": "Require Review for Git Push & Remote Operations",
        "description": "Requires human review before pushing code or mutating remote repositories.",
        "policy_type": "command",
        "action_type": "command",
        "pattern": "git push|git remote",
        "decision": "REVIEW",
        "severity": "medium",
        "risk_score_base": 52,
        "enabled": True,
        "requires_approval": True,
    },
    {
        "name": "Allow Safe Read-Only & Dev Inspection Commands",
        "description": "Allows benign workspace inspection and safe dev commands (pwd, ls, dir, git status, python --version, npm run dev).",
        "policy_type": "command",
        "action_type": "command",
        "pattern": "pwd|ls|dir|git status|git log|git diff|python --version|node --version|npm --version|npm run dev|pytest",
        "decision": "ALLOW",
        "severity": "low",
        "risk_score_base": 8,
        "enabled": True,
        "requires_approval": False,
    },
]


DEFAULT_AGENTS = [
    {
        "name": "Sentinel Demo Coding Agent",
        "agent_type": "demo",
        "model_name": "deterministic-demo-v1",
        "description": "Built-in local demonstration coding agent for full-stack project generation and security scenario testing.",
        "status": "active",
    },
    {
        "name": "Ollama Local Coder",
        "agent_type": "ollama",
        "model_name": settings.OLLAMA_MODEL,
        "description": "Local-first LLM coding agent powered by Ollama (optional; falls back cleanly if Ollama is offline).",
        "status": "active",
    },
    {
        "name": "External Agent Adapter",
        "agent_type": "external",
        "model_name": "generic-mcp-adapter",
        "description": "Extensible adapter interface for external local coding agents routing tool calls through SentinelAI.",
        "status": "active",
    },
]


def init_db(db_engine=None) -> None:
    """Create all database tables."""
    target_engine = db_engine or engine
    Base.metadata.create_all(bind=target_engine)


def seed_initial_data(db: Session) -> None:
    """Seed bootstrap admin account, default agents, and baseline security policies."""
    admin = db.query(User).filter(User.username == settings.BOOTSTRAP_ADMIN_USERNAME).first()
    if not admin:
        admin = User(
            username=settings.BOOTSTRAP_ADMIN_USERNAME,
            email=settings.BOOTSTRAP_ADMIN_EMAIL,
            full_name="SentinelAI Security Administrator",
            hashed_password=hash_password(settings.BOOTSTRAP_ADMIN_PASSWORD),
            role="admin",
            is_active=True,
        )
        db.add(admin)
        db.flush()

    for agent_data in DEFAULT_AGENTS:
        existing_agent = db.query(Agent).filter(Agent.name == agent_data["name"]).first()
        if not existing_agent:
            db.add(Agent(**agent_data))

    for policy_data in DEFAULT_POLICIES:
        existing_policy = db.query(SecurityPolicy).filter(SecurityPolicy.name == policy_data["name"]).first()
        if not existing_policy:
            db.add(SecurityPolicy(created_by_id=admin.id, **policy_data))

    db.commit()

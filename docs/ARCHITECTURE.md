# SentinelAI Architecture

## 1. High-Level System Components

1. **React SOC Frontend (`frontend/`)**
   - 13 routed pages covering authentication, live monitoring, threat exploration, agent sessions, approvals, policy management, filesystem & network telemetry, audit logs, AI risk analysis, and settings.
   - Connects over REST (`/api/*`) with JWT Bearer tokens and WebSocket (`/ws/security-events`) for real-time updates.

2. **FastAPI Control Plane (`backend/app/api/`, `backend/app/services/`)**
   - `FirewallOrchestrator` acts as the single choke point for all agent tool proposals.
   - No AI agent is permitted to call `subprocess(..., shell=True)` or unrestricted host APIs directly.

3. **Policy & Enforcement Engines (`backend/app/firewall/`, `backend/app/security/`)**
   - `command_parser.py`: Tokenizes commands cleanly (`shlex.split`), flags shell metacharacters (`;`, `&&`, `||`, `|`, `` ` ``, `$(`, redirection), extracts candidate file paths and URLs, and infers requested permissions.
   - `policy_engine.py`: Evaluates parsed commands against baseline security invariants and dynamic `SecurityPolicy` database rules (`BLOCK` > `REVIEW` > `ALLOW` precedence).
   - `filesystem_guard.py`: Enforces workspace confinement, rejects `..` traversal and null bytes, resolves symbolic links (`os.path.realpath`) before authorization, and blocks access to `.env`, SSH keys, and system files.
   - `network_guard.py`: Enforces URL scheme validation, SSRF blocks (private/loopback/cloud metadata IPs), domain blocklists, allowlists, and unknown-domain review warnings.

4. **Hybrid AI Risk Engine (`backend/app/ai/`)**
   - Deterministic rule score (`0–100`) serves as the mandatory baseline.
   - Scikit-learn TF-IDF + LogisticRegression classifier trained on `LABELED_SECURITY_DATASET` provides an explainable advisory score and top token weights.
   - Optional `OllamaClient` provides local LLM explanations when Ollama is running.

5. **Execution Sandbox (`backend/app/sandbox/executor.py`)**
   - Uses Docker SDK with hardened flags (`user="1000:1000"`, `read_only=True`, `cap_drop=["ALL"]`, `network_disabled=True`, memory/CPU/PID/timeout caps) and mounts only `sandbox_workspace/`.
   - Falls back to transparent **Simulation Mode** when Docker is unavailable.

6. **Tamper-Evident Audit Ledger (`backend/app/security/audit_service.py`)**
   - Chains every `AuditLog` row via `entry_hash = SHA256(canonical_json(..., prev_hash))`.

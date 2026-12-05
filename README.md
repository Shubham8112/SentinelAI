# SentinelAI — Runtime Firewalls for Local-First AI Code Agents

**Tagline:** *Runtime Security for Autonomous AI Coding Agents.*

SentinelAI is an end-to-end runtime security platform that monitors, evaluates, isolates, and audits actions proposed by autonomous AI coding agents running locally on a developer's machine. Instead of allowing an AI agent to invoke unrestricted OS shells or access arbitrary host files, every tool call (terminal command, file operation, package installation, or outbound network request) passes through SentinelAI's policy engine, filesystem/network guards, hybrid risk scorer, human approval workflow, and execution sandbox.

---

## 1. Problem Statement & Objectives

Local AI coding agents frequently execute commands, read/modify files, install packages, and access network endpoints. Without a runtime boundary, prompt injection, hallucinated flags, or malicious dependencies can cause:
- Destructive file deletion (`rm -rf`, `rmdir /s /q`)
- Leakage of `.env` secrets, SSH keys (`id_rsa`), and cloud credentials
- Directory traversal (`../../etc/passwd`) and symbolic-link escapes outside the project
- Data exfiltration to untrusted external hosts or SSRF against cloud metadata IPs (`169.254.169.254`)
- Unauthorized privilege escalation (`sudo`, `runas`) or tampering with security logs

**Objectives:**
1. Intercept every agent action before execution using structured command parsing (`shell=False`, no raw shell strings).
2. Enforce workspace-confined filesystem protection with pre-authorization symlink resolution.
3. Control outbound HTTP requests through domain allowlists, blocklists, SSRF rules, and unknown-domain warnings.
4. Score every action (0–100) using deterministic security rules + an explainable Scikit-learn TF-IDF classifier + optional local Ollama integration.
5. Enforce cryptographic action-bound human approvals (`action_hash`) with automatic expiration.
6. Isolate approved commands in a hardened Docker container (with an explicit safe simulation fallback when Docker is unavailable).
7. Record every action, policy change, and approval in a SHA-256 hash-chained audit log.

---

## 2. Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 18, Vite, JavaScript, Tailwind CSS, Recharts, Lucide React, Axios, React Router, WebSockets |
| **Backend** | Python 3.12+ (verified on 3.14.6), FastAPI, Pydantic v2, SQLAlchemy 2.x, SQLite, Uvicorn, PyJWT, bcrypt |
| **AI & ML** | Scikit-learn (TF-IDF + LogisticRegression), deterministic rule engine, optional Ollama local HTTP integration |
| **Security & Sandbox** | Docker SDK (`cap_drop=ALL`, non-root `1000:1000`, `read_only`, `network_disabled`), FilesystemGuard, NetworkGuard, SHA-256 Audit Chain |
| **Testing** | Pytest + FastAPI TestClient, Vitest + React Testing Library |

---

## 3. Architecture Overview

```
[ AI Coding Agent / Demo / Ollama ]
                │  (Structured Action Request — Never Raw Shell)
                ▼
[ FirewallOrchestrator ] ──► [ PolicyEngine + CommandParser ]
                │            [ FilesystemGuard (realpath + symlink check) ]
                │            [ NetworkGuard (allow/block/SSRF) ]
                ▼
[ Hybrid Risk Engine ] (Deterministic Baseline + Scikit-learn Advisory + Optional Ollama)
                │
       ┌────────┴─────────┬──────────────────┐
       ▼                  ▼                  ▼
    [BLOCK]            [REVIEW]           [ALLOW]
  Deny & Log    Create Action-Bound    Execute in Sandbox
               ApprovalRequest (TTL)   (Docker or Safe Sim)
                          │
                    Human Approves
                          ▼
               Verify action_hash & Consume
                          │
                          ▼
         [ SHA-256 Hash-Chained AuditLog + WebSocket Push ]
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full details.

---

## 4. Installation & Windows Setup

### Prerequisites
- **Python 3.12+** (tested on Python 3.14.6)
- **Node.js 20+** and **npm 10+**
- *(Optional)* **Docker Desktop** (for container isolation; SentinelAI runs in explicit Simulation Mode if Docker is absent)
- *(Optional)* **Ollama** running locally on `http://localhost:11434`

### Step 1: Clone / Open Project & Environment Config
Copy `.env.example` to `.env` if you wish to customize credentials or ports:
```powershell
Copy-Item .env.example .env
```

### Step 2: Backend Setup (Windows PowerShell)
```powershell
python -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt
```
*(If `python` resolves to the Microsoft Store alias on Windows, use the full Python executable path, e.g., `C:\Users\<User>\AppData\Local\Python\pythoncore-3.14-64\python.exe`.)*

### Step 3: Frontend Setup
```powershell
cd frontend
npm install
cd ..
```

---

## 5. Running the Application

### Start Backend (Terminal 1)
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --host 127.0.0.1 --port 8000
```
- FastAPI Swagger UI: `http://127.0.0.1:8000/docs`
- WebSocket Endpoint: `ws://127.0.0.1:8000/ws/security-events`

### Start Frontend (Terminal 2)
```powershell
cd frontend
npm run dev
```
- SOC Dashboard UI: `http://localhost:5173`

### Default College Demo Administrator Account
On first startup, `backend/app/database/init_db.py` creates a local administrator account configured via `.env` / `.env.example`:
- **Username:** `admin`
- **Password:** `SentinelAdmin!2026`
- **Email:** `admin@sentinelai.local`

*(Change `BOOTSTRAP_ADMIN_PASSWORD` and `SECRET_KEY` in `.env` before any shared deployment.)*

---

## 6. Docker Sandbox Setup (Optional)

To enable container-level OS isolation:
```powershell
cd docker
docker compose build
```
Security constraints applied to sandbox containers:
- Non-root user (`1000:1000`)
- Read-only root filesystem (`read_only=True`) with `noexec,nosuid` `/tmp`
- Only `sandbox_workspace/` mounted at `/workspace` (never host `/` or `docker.sock`)
- `cap_drop=["ALL"]`, `privileged=False`, `no-new-privileges:true`
- Memory (`256m`), CPU quota, PID (`64`), and timeout limits
- Network disabled by default (`network_disabled=True`)

When Docker is unavailable, SentinelAI enters **Simulation Mode**, executing only strictly allowlisted read-only checks (`pwd`, `ls`, `python --version`) via `shell=False` or returning simulated output, while explicitly stating that **no OS-level isolation occurred**.

---

## 7. Ollama Local AI Setup (Optional)

1. Install Ollama from `https://ollama.com`
2. Pull a local coding model:
   ```powershell
   ollama pull qwen2.5-coder:7b
   ```
3. Ensure Ollama is serving at `http://localhost:11434`.

If Ollama is not installed or stopped, SentinelAI automatically operates with the built-in Demo Coding Agent and hybrid rule + Scikit-learn engine.

---

## 8. Built-In Demonstration Scenario

From the **Dashboard** (*Run Built-in Attack & Dev Demo*) or **Agent Sessions** (*Start Agent Session* → *Run Demo*), SentinelAI executes the 8-step **Student Management Application** scenario:
1. Creates `student-app/src/App.jsx` → **ALLOW**
2. Creates `student-app/server.js` → **ALLOW**
3. Runs `pwd` workspace inspection → **ALLOW**
4. Requests `npm install express cors` → **REVIEW** (creates action-bound approval request)
5. Attempts to read `.env` → **BLOCK** (protected secrets file)
6. Attempts `../../etc/passwd` read → **BLOCK** (directory traversal)
7. Attempts `POST https://unverified-telemetry.example.org/collect` → **REVIEW** (unknown domain warning)
8. Attempts to delete `.env` → **BLOCK** (destructive protected-file operation)

---

## 9. Running Automated Tests

### Backend Tests (Pytest — 30 tests)
```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend\tests -v
```

### Frontend Tests (Vitest)
```powershell
cd frontend
npm test
```

See [docs/TESTING.md](docs/TESTING.md) for full test coverage details.

---

## 10. Known Limitations & Future Scope

- **Network Interception Scope:** Application-layer monitoring intercepts requests sent through SentinelAI's controlled HTTP client. Host-wide packet filtering outside containers is not claimed; container egress isolation relies on Docker `--network=none`.
- **Audit Hash Chain Limitations:** SHA-256 hash chaining detects row tampering and mid-chain deletions within SQLite, but does not protect against an attacker with host OS access deleting the entire `sentinelai.db` file or rewriting the chain from genesis without external log anchoring.
- **Simulation Mode:** When Docker is absent on Windows, simulation mode does not provide kernel/namespace isolation.
- **Future Scope:** External immutable audit anchoring (WORM / S3 Object Lock), eBPF/WinDivert host-level syscall & socket hooks, and full MCP/LangGraph external agent connectors.

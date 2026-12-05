# Testing Guide

## Backend Automated Tests (`backend/tests/test_sentinelai.py`)

All backend tests run against isolated temporary SQLite databases and temporary workspace directories (`tmp_path`) so no destructive commands ever touch the real host.

**Command:**
```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend\tests -v
```

**Covered Scenarios (30 test cases):**
1. Unauthenticated access rejection, user registration, login, and `/api/auth/me`
2. Safe command allowlisting (`pwd`, `ls`, `dir`, `git status`, `python --version`, `npm run dev`) & execution
3. Dangerous command blocking (`rm -rf`, `rmdir /s /q`, `sudo`, `ls && rm -rf`, `powershell -enc`, firewall tampering, `nc -e` reverse shell)
4. Protected file blocking (`.env`, `.env.production`, `.ssh/id_rsa`, `credentials.json`, `secrets.yaml`)
5. Directory traversal blocking (`../../etc/passwd`, Windows `..\\..\\`)
6. Symlink escape detection & blocking
7. Workspace file creation and reading via controlled file API
8. Network firewall allowlists, SSRF metadata blocking (`169.254.169.254`), exfiltration blocklists, and unknown-domain review
9. Action-bound human approval workflow (mismatch rejection, valid execution, replay prevention)
10. Approval expiration and rejection enforcement
11. Hybrid risk scoring ranges & guarantee that ML cannot override mandatory `BLOCK`
12. SHA-256 audit hash-chain verification & tampering detection
13. Agent session lifecycle (create, demo scenario, pause blocks execution, stop terminates)
14. Dynamic policy CRUD affecting evaluation & recording audit events
15. Sandbox metacharacter refusal & transparent simulation status

## Frontend Automated Tests (`frontend/src/App.test.jsx`)

**Command:**
```powershell
cd frontend
npm test
```
Verifies decision badges, risk badges, empty states, and login form rendering using Vitest & React Testing Library.

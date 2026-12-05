# API Documentation

Interactive OpenAPI / Swagger documentation is automatically served by FastAPI at `http://127.0.0.1:8000/docs`.

## Endpoint Groups

### Authentication
- `POST /api/auth/register` — Register analyst account & return JWT
- `POST /api/auth/login` — Authenticate & return JWT
- `GET /api/auth/me` — Current user profile
- `PUT /api/auth/profile` — Update full name / email
- `POST /api/auth/change-password` — Update password

### Dashboard
- `GET /api/dashboard/summary` — Live KPIs, sandbox mode, network summary, recent incidents
- `GET /api/dashboard/activity` — Time-series event counts & command timeline
- `GET /api/dashboard/threat-distribution` — Risk level & threat category counts

### Agents & Sessions
- `GET /api/agents` — List registered agent adapters
- `POST /api/agents/sessions` — Start monitored session
- `GET /api/agents/sessions` — List all sessions
- `GET /api/agents/sessions/{id}` — Session details
- `GET /api/agents/sessions/{id}/events` — Session action history
- `POST /api/agents/sessions/{id}/pause` — Pause active session
- `POST /api/agents/sessions/{id}/resume` — Resume paused session
- `POST /api/agents/sessions/{id}/stop` — Terminate session
- `POST /api/agents/sessions/{id}/demo` — Run 8-step Student Management App demo scenario

### Firewall
- `POST /api/firewall/evaluate` — Evaluate action without executing
- `POST /api/firewall/execute` — Evaluate and execute if `ALLOW` or valid `approval_uid`
- `GET /api/firewall/events` — Query filtered security events
- `GET /api/firewall/sandbox-status` — Docker / simulation mode status

### Approvals
- `GET /api/approvals` — List approval requests (auto-expires stale pending items)
- `POST /api/approvals/{id}/approve` — Approve pending request
- `POST /api/approvals/{id}/reject` — Reject pending request
- `POST /api/approvals/{id}/expire` — Manually expire pending request
- `POST /api/approvals/{id}/execute` — Execute an approved request using its bound hash

### Policies, Monitoring, Audit & AI
- `GET/POST /api/policies`, `PUT/DELETE /api/policies/{id}` — Policy CRUD (logged to audit chain)
- `GET /api/monitoring/filesystem`, `GET /api/monitoring/workspace-files`, `GET /api/monitoring/network`
- `GET /api/audit`, `GET /api/audit/verify`, `GET /api/audit/export`
- `GET /api/ai/status`, `POST /api/ai/analyze`, `GET /api/ai/assessments`
- `WS /ws/security-events` — Real-time WebSocket stream

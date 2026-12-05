# Database Design

SentinelAI uses SQLAlchemy 2.x ORM with SQLite (`PRAGMA foreign_keys=ON`).

## Entity Relationship Summary

| Table | Primary Key | Key Foreign Keys | Purpose |
| :--- | :--- | :--- | :--- |
| `users` | `id` | — | Authenticated operators (`admin`, `analyst`, `viewer`) with bcrypt password hashes |
| `agents` | `id` | — | Registered agent adapters (`demo`, `ollama`, `external`) |
| `agent_sessions` | `id` | `agent_id → agents.id`, `user_id → users.id` | Tracks session lifecycle, workspace path, and action counters |
| `security_policies` | `id` | `created_by_id → users.id` | Configurable firewall policies (`ALLOW`, `REVIEW`, `BLOCK`) |
| `security_events` | `id` | `session_id`, `agent_id`, `matched_policy_id` | Every intercepted action, risk score, decision, and execution result |
| `approval_requests` | `id` | `event_id`, `session_id`, `decided_by_id` | Action-bound approvals with `action_hash` (SHA-256) and `expires_at` |
| `file_access_events` | `id` | `session_id`, `event_id` | Workspace path evaluations, symlink & traversal flags |
| `network_events` | `id` | `session_id`, `event_id` | Outbound domain/port evaluations and SSRF blocks |
| `audit_logs` | `id` | — (indexed `session_id`, `agent_id`) | Append-only hash-chained ledger (`prev_hash`, `entry_hash`) |
| `risk_assessments` | `id` | `event_id`, `session_id` | Rule score, ML advisory score/label/confidence, and explanation factors |

## Indexes & Constraints
- Unique indexes on `users.username`, `users.email`, `agents.name`, `agent_sessions.session_uid`, `security_events.event_uid`, `approval_requests.request_uid`, `audit_logs.event_uid`.
- Composite index `ix_security_events_decision_ts` on `(decision, timestamp)` for fast SOC dashboard queries.
- Foreign key enforcement enabled on SQLite connections via `PRAGMA foreign_keys=ON`.

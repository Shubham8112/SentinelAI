# Security Model & Threat Mitigations

## 1. Zero Direct Shell Execution
AI agents never execute strings via `shell=True`. Commands are tokenized via `shlex.split` and evaluated structurally. Any presence of shell chaining or redirection (`;`, `&&`, `||`, `|`, `` ` ``, `$(`, `>`, `<`) is immediately blocked as `shell_injection`.

## 2. Filesystem Confinement & Symlink Safety
- All paths are resolved with `os.path.realpath` **prior** to authorization.
- If any symlink along a path resolves outside `workspace_root`, it is blocked as `symlink_escape`.
- `..` traversal sequences and null bytes are blocked.
- Sensitive patterns (`.env`, `.env.*`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `.ssh/*`, `credentials.json`, `/etc/passwd`, `/etc/shadow`) are protected by default.

## 3. Action-Bound Human Approvals
Approval requests compute a SHA-256 fingerprint:
```
action_hash = SHA256(canonical_json({
  action_type, requested_command, arguments, working_directory, requested_permissions
}))
```
- An approval for `npm install axios` **cannot** authorize `npm install malicious-pkg`.
- Approvals expire automatically after 15 minutes (`expires_at`) and are single-use (`consumed` after execution).

## 4. Hybrid Risk Scoring Guarantees
- `0–30`: Low risk
- `31–60`: Medium risk
- `61–80`: High risk
- `81–100`: Critical risk
- Deterministic rule blocks (`BLOCK`) cannot be downgraded or overridden by the Scikit-learn advisory classifier.

## 5. Audit Chain Limitations
Hash chaining guarantees tamper-evidence for row edits and mid-chain deletions in SQLite, but does not prevent complete database file deletion or full-chain regeneration by an attacker with host write access unless anchored externally.

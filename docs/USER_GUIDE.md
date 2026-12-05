# SentinelAI User Guide

1. **Sign In:** Start backend & frontend servers and open `http://localhost:5173`. Sign in with the bootstrap admin account (`admin` / `SentinelAdmin!2026`) or register a new analyst account.
2. **Run the Built-in Demo:** On the **Dashboard**, click **Run Built-in Attack & Dev Demo** (or go to **Agent Sessions** → **Start Agent Session** → **Run Demo**). Observe allowed file creations, pending package/network approvals, and blocked `.env`/traversal attacks.
3. **Authorize Pending Actions:** Open **Approval Center** to inspect pending `npm install` or unknown-domain requests, review their `action_hash` and risk score, click **Approve**, and then **Execute Bound Action**.
4. **Test Custom Commands & Paths:** Use **Live Monitoring**, **Filesystem Protection**, or **Network Monitoring** to test arbitrary commands, traversal attempts, or URLs.
5. **Manage Policies:** Open **Security Policies** to create custom rules, toggle policies on/off, or delete test rules.
6. **Verify Audit Chain:** Open **Audit Logs**, click **Verify Hash Chain** to verify cryptographic integrity, and click **Export CSV** to download an audit report.

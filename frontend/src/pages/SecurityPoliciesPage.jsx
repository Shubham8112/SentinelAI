import React, { useEffect, useState } from 'react'
import { Plus, Power, SlidersHorizontal, Trash2 } from 'lucide-react'
import { policiesApi } from '../services/api'
import { ConfirmModal, DecisionBadge, LoadingPanel } from '../components/Badges'

const EMPTY_FORM = {
  name: '',
  description: '',
  policy_type: 'command',
  action_type: 'command',
  pattern: '',
  decision: 'BLOCK',
  severity: 'high',
  risk_score_base: 80,
  requires_approval: false,
  protected_paths: '',
  allowed_domains: '',
  blocked_domains: '',
}

export default function SecurityPoliciesPage() {
  const [policies, setPolicies] = useState([])
  const [loading, setLoading] = useState(true)
  const [showForm, setShowForm] = useState(false)
  const [form, setForm] = useState(EMPTY_FORM)
  const [error, setError] = useState('')
  const [deleteTarget, setDeleteTarget] = useState(null)

  const loadPolicies = async () => {
    try {
      const res = await policiesApi.list()
      setPolicies(res.data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadPolicies()
  }, [])

  const splitCsv = (s) => s.split(',').map((x) => x.trim()).filter(Boolean)

  const handleCreate = async (e) => {
    e.preventDefault()
    setError('')
    try {
      await policiesApi.create({
        name: form.name,
        description: form.description,
        policy_type: form.policy_type,
        action_type: form.action_type,
        pattern: form.pattern,
        decision: form.decision,
        severity: form.severity,
        risk_score_base: Number(form.risk_score_base),
        enabled: true,
        requires_approval: form.decision === 'REVIEW' || form.requires_approval,
        protected_paths: splitCsv(form.protected_paths),
        allowed_domains: splitCsv(form.allowed_domains),
        blocked_domains: splitCsv(form.blocked_domains),
      })
      setForm(EMPTY_FORM)
      setShowForm(false)
      await loadPolicies()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to create policy.')
    }
  }

  const toggleEnabled = async (policy) => {
    await policiesApi.update(policy.id, { enabled: !policy.enabled })
    await loadPolicies()
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Security Policy Management</h1>
          <p className="text-xs text-slate-400">
            Create, enable/disable, and manage runtime firewall policies. All policy modifications are hash-chained in the audit log.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowForm((v) => !v)}
          className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3.5 py-2 text-xs font-semibold text-white"
        >
          <Plus className="h-3.5 w-3.5" />
          {showForm ? 'Close Form' : 'New Policy'}
        </button>
      </div>

      {showForm && (
        <form onSubmit={handleCreate} className="rounded-xl border border-slate-800 bg-[#11192C] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <SlidersHorizontal className="h-4 w-4 text-sky-400" />
            Create Security Policy
          </h2>
          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
              {error}
            </div>
          )}
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Policy Name</label>
              <input
                type="text"
                required
                value={form.name}
                onChange={(e) => setForm({ ...form, name: e.target.value })}
                placeholder="Block Sensitive DB Dump"
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Policy Type</label>
              <select
                value={form.policy_type}
                onChange={(e) => setForm({ ...form, policy_type: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              >
                <option value="command">command</option>
                <option value="filesystem">filesystem</option>
                <option value="network">network</option>
                <option value="general">general</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Action Type</label>
              <select
                value={form.action_type}
                onChange={(e) => setForm({ ...form, action_type: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              >
                <option value="command">command</option>
                <option value="package_install">package_install</option>
                <option value="network_request">network_request</option>
                <option value="all">all</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Decision</label>
              <select
                value={form.decision}
                onChange={(e) => setForm({ ...form, decision: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              >
                <option value="BLOCK">BLOCK</option>
                <option value="REVIEW">REVIEW</option>
                <option value="ALLOW">ALLOW</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Severity</label>
              <select
                value={form.severity}
                onChange={(e) => setForm({ ...form, severity: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              >
                <option value="low">low</option>
                <option value="medium">medium</option>
                <option value="high">high</option>
                <option value="critical">critical</option>
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Base Risk Score (0–100)</label>
              <input
                type="number"
                min={0}
                max={100}
                value={form.risk_score_base}
                onChange={(e) => setForm({ ...form, risk_score_base: e.target.value })}
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Match Pattern (pipe-separated keywords)</label>
              <input
                type="text"
                value={form.pattern}
                onChange={(e) => setForm({ ...form, pattern: e.target.value })}
                placeholder="pg_dump|mysqldump|sqlite3"
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 font-mono text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Description</label>
              <input
                type="text"
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                placeholder="Prevents agents from dumping local databases."
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Protected Paths (comma-separated)</label>
              <input
                type="text"
                value={form.protected_paths}
                onChange={(e) => setForm({ ...form, protected_paths: e.target.value })}
                placeholder=".env.staging, config/secrets.json"
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Allowed Domains (comma-separated)</label>
              <input
                type="text"
                value={form.allowed_domains}
                onChange={(e) => setForm({ ...form, allowed_domains: e.target.value })}
                placeholder="docs.python.org, react.dev"
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Blocked Domains (comma-separated)</label>
              <input
                type="text"
                value={form.blocked_domains}
                onChange={(e) => setForm({ ...form, blocked_domains: e.target.value })}
                placeholder="bad-mirror.example"
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
              />
            </div>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
            >
              Save Policy
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <LoadingPanel />
      ) : (
        <div className="space-y-3">
          {policies.map((p) => (
            <div
              key={p.id}
              className={`rounded-xl border bg-[#11192C] p-4 transition-opacity ${
                p.enabled ? 'border-slate-800' : 'border-slate-800/40 opacity-60'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-slate-100">{p.name}</span>
                    <DecisionBadge decision={p.decision} />
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] uppercase text-sky-400">
                      {p.policy_type}
                    </span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] uppercase text-slate-300">
                      {p.severity} ({p.risk_score_base})
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">{p.description}</p>
                  {p.pattern && (
                    <div className="text-[11px] font-mono text-slate-500">
                      Pattern: <span className="text-slate-300">{p.pattern}</span>
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => toggleEnabled(p)}
                    className={`inline-flex items-center gap-1 rounded-lg border px-3 py-1.5 text-xs font-medium ${
                      p.enabled
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                        : 'border-slate-700 bg-slate-800 text-slate-400'
                    }`}
                  >
                    <Power className="h-3.5 w-3.5" />
                    {p.enabled ? 'Enabled' : 'Disabled'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setDeleteTarget(p)}
                    className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-1.5 text-rose-400 hover:bg-rose-500/20"
                    title="Delete Policy"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      <ConfirmModal
        open={Boolean(deleteTarget)}
        title="Delete Security Policy?"
        message={`Are you sure you want to delete '${deleteTarget?.name}'? This action will be recorded in the audit log.`}
        confirmText="Delete Policy"
        danger
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          const id = deleteTarget.id
          setDeleteTarget(null)
          await policiesApi.remove(id)
          await loadPolicies()
        }}
      />
    </div>
  )
}

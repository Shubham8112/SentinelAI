import React, { useEffect, useState } from 'react'
import { CheckCircle2, Download, FileSearch, ShieldAlert, ShieldCheck } from 'lucide-react'
import { auditApi } from '../services/api'
import { DecisionBadge, EmptyState, LoadingPanel, StatusBadge } from '../components/Badges'

export default function AuditLogsPage() {
  const [logs, setLogs] = useState([])
  const [loading, setLoading] = useState(true)
  const [verification, setVerification] = useState(null)
  const [search, setSearch] = useState('')
  const [decision, setDecision] = useState('')
  const [minRisk, setMinRisk] = useState('')
  const [selected, setSelected] = useState(null)

  const loadLogs = async () => {
    setLoading(true)
    try {
      const params = { limit: 200 }
      if (search.trim()) params.search = search.trim()
      if (decision) params.decision = decision
      if (minRisk !== '') params.min_risk = Number(minRisk)
      const res = await auditApi.list(params)
      setLogs(res.data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadLogs()
  }, [decision])

  const handleVerify = async () => {
    const res = await auditApi.verify()
    setVerification(res.data)
  }

  const handleExport = async () => {
    const params = {}
    if (search.trim()) params.search = search.trim()
    if (decision) params.decision = decision
    if (minRisk !== '') params.min_risk = Number(minRisk)
    const res = await auditApi.exportCsv(params)
    const url = window.URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }))
    const a = document.createElement('a')
    a.href = url
    a.download = 'sentinelai_audit_logs.csv'
    document.body.appendChild(a)
    a.click()
    a.remove()
    window.URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Tamper-Evident Security Audit Logs</h1>
          <p className="text-xs text-slate-400">
            Cryptographically linked SHA-256 event chain recording every evaluated action, policy change, and approval.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleVerify}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-2 text-xs font-semibold text-sky-300 hover:bg-sky-500/25"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Verify Hash Chain
          </button>
          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-3.5 py-2 text-xs font-medium text-slate-200"
          >
            <Download className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {verification && (
        <div
          className={`rounded-xl border p-4 text-xs space-y-1.5 ${
            verification.valid
              ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
              : 'border-rose-500/30 bg-rose-500/10 text-rose-300'
          }`}
        >
          <div className="flex items-center gap-2 font-semibold">
            {verification.valid ? <CheckCircle2 className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
            {verification.message} ({verification.verified_entries}/{verification.total_entries} verified)
          </div>
          <p className="text-[11px] opacity-85">{verification.limitation_note}</p>
        </div>
      )}

      {/* Search & Filters */}
      <form
        onSubmit={(e) => {
          e.preventDefault()
          loadLogs()
        }}
        className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-[#11192C] p-4"
      >
        <input
          type="text"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder="Search operation, policy, actor..."
          className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
        />
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
        >
          <option value="">All Decisions</option>
          <option value="ALLOW">ALLOW</option>
          <option value="REVIEW">REVIEW</option>
          <option value="BLOCK">BLOCK</option>
        </select>
        <input
          type="number"
          min={0}
          max={100}
          value={minRisk}
          onChange={(e) => setMinRisk(e.target.value)}
          placeholder="Min Risk (0-100)"
          className="w-36 rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
        />
        <button
          type="submit"
          className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
        >
          Apply
        </button>
      </form>

      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
        {loading ? (
          <LoadingPanel />
        ) : logs.length === 0 ? (
          <EmptyState
            icon={FileSearch}
            title="No Audit Entries Found"
            description="No audit records match your current query."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="pb-2.5 font-medium">#</th>
                  <th className="pb-2.5 font-medium">Actor</th>
                  <th className="pb-2.5 font-medium">Operation</th>
                  <th className="pb-2.5 font-medium">Decision</th>
                  <th className="pb-2.5 font-medium">Risk</th>
                  <th className="pb-2.5 font-medium">Entry Hash</th>
                  <th className="pb-2.5 font-medium">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {logs.map((row) => (
                  <tr
                    key={row.id}
                    onClick={() => setSelected(row)}
                    className="cursor-pointer hover:bg-slate-800/30"
                  >
                    <td className="py-2.5 pr-3 font-mono text-slate-500">{row.id}</td>
                    <td className="py-2.5 pr-3 text-slate-300">{row.actor_username}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200 max-w-xs truncate">
                      {row.requested_operation}
                    </td>
                    <td className="py-2.5 pr-3">
                      <DecisionBadge decision={row.security_decision} />
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{row.risk_score}</td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-sky-400">
                      {row.entry_hash.slice(0, 14)}…
                    </td>
                    <td className="py-2.5 text-slate-500 whitespace-nowrap">
                      {new Date(row.timestamp).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selected && (
        <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5 text-xs space-y-2.5">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-200">Audit Event Detail #{selected.id}</h3>
            <button
              type="button"
              onClick={() => setSelected(null)}
              className="text-slate-400 hover:text-slate-200"
            >
              Close
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <DecisionBadge decision={selected.security_decision} />
            <StatusBadge status={selected.execution_status} />
            <span className="text-slate-400">Policy: {selected.policy_matched}</span>
          </div>
          <p className="text-slate-300">{selected.explanation}</p>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2 font-mono text-[11px] bg-[#0A101F] border border-slate-800 p-3 rounded-lg">
            <div className="break-all">
              <span className="text-slate-500">prev_hash: </span>
              <span className="text-slate-300">{selected.prev_hash}</span>
            </div>
            <div className="break-all">
              <span className="text-slate-500">entry_hash: </span>
              <span className="text-sky-400">{selected.entry_hash}</span>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

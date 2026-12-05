import React, { useEffect, useState } from 'react'
import { Check, CheckSquare, Clock, Play, X } from 'lucide-react'
import { approvalsApi } from '../services/api'
import { EmptyState, LoadingPanel, RiskBadge, StatusBadge } from '../components/Badges'

export default function ApprovalCenterPage() {
  const [approvals, setApprovals] = useState([])
  const [filter, setFilter] = useState('')
  const [loading, setLoading] = useState(true)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')

  const loadApprovals = async () => {
    setLoading(true)
    try {
      const res = await approvalsApi.list(filter ? { status: filter } : {})
      setApprovals(res.data)
    } catch {
      // handled
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadApprovals()
  }, [filter])

  const act = async (fn, uid, label) => {
    setMessage('')
    setError('')
    try {
      const res = await fn(uid)
      if (label === 'execute') {
        setMessage(
          `Executed ${uid}: ${res.data.execution_output || res.data.execution_status}`
        )
      } else {
        setMessage(`Request ${uid} updated: ${res.data.status}`)
      }
      await loadApprovals()
    } catch (err) {
      setError(err.response?.data?.detail || `Failed to ${label} request.`)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Human Approval Center</h1>
          <p className="text-xs text-slate-400">
            Every approval is cryptographically bound via SHA-256 to its exact command, arguments, working directory, and permissions.
          </p>
        </div>
        <select
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#11192C] px-3 py-2 text-xs text-slate-100"
        >
          <option value="">All Approval Requests</option>
          <option value="pending">Pending Only</option>
          <option value="approved">Approved (Ready to Execute)</option>
          <option value="consumed">Consumed / Executed</option>
          <option value="rejected">Rejected</option>
          <option value="expired">Expired</option>
        </select>
      </div>

      {message && (
        <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {message}
        </div>
      )}
      {error && (
        <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {loading ? (
        <LoadingPanel />
      ) : approvals.length === 0 ? (
        <EmptyState
          icon={CheckSquare}
          title="No Approval Requests Found"
          description="Actions flagged as REVIEW (e.g., npm install, pip install, git push, or unknown network domains) will appear here for authorization."
        />
      ) : (
        <div className="space-y-3">
          {approvals.map((req) => {
            const args = (() => {
              try { return JSON.parse(req.arguments_json || '[]') } catch { return [] }
            })()
            const perms = (() => {
              try { return JSON.parse(req.requested_permissions_json || '[]') } catch { return [] }
            })()
            const fullCmd = [req.requested_command, ...args].join(' ').trim()

            return (
              <div
                key={req.request_uid}
                className="rounded-xl border border-slate-800 bg-[#11192C] p-5 space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-xs text-sky-400 font-semibold">{req.request_uid}</span>
                    <StatusBadge status={req.status} />
                    <RiskBadge score={req.risk_score} level={req.risk_score > 60 ? 'high' : 'medium'} />
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                      {req.action_type}
                    </span>
                  </div>
                  <span className="text-[11px] text-slate-400">
                    Expires: {new Date(req.expires_at).toLocaleString()}
                  </span>
                </div>

                <div className="rounded-lg border border-slate-800 bg-[#0A101F] p-3 font-mono text-xs text-slate-100">
                  {fullCmd}
                </div>

                <div className="grid grid-cols-1 gap-2 text-xs md:grid-cols-3 text-slate-400">
                  <div>
                    <span className="text-slate-500">Reason: </span>
                    <span className="text-slate-300">{req.reason}</span>
                  </div>
                  <div>
                    <span className="text-slate-500">Permissions: </span>
                    <span className="text-sky-300 font-mono">{perms.join(', ') || 'none'}</span>
                  </div>
                  <div className="truncate">
                    <span className="text-slate-500">Action Hash: </span>
                    <span className="font-mono text-[11px] text-slate-400">{req.action_hash.slice(0, 20)}…</span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <span className="text-[11px] text-slate-500">
                    Created {new Date(req.created_at).toLocaleString()}
                    {req.decision_note ? ` · Note: ${req.decision_note}` : ''}
                  </span>

                  <div className="flex items-center gap-2">
                    {req.status === 'pending' && (
                      <>
                        <button
                          type="button"
                          onClick={() => act((id) => approvalsApi.approve(id, 'Approved by operator'), req.request_uid, 'approve')}
                          className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-white"
                        >
                          <Check className="h-3.5 w-3.5" />
                          Approve
                        </button>
                        <button
                          type="button"
                          onClick={() => act((id) => approvalsApi.reject(id, 'Rejected by operator'), req.request_uid, 'reject')}
                          className="inline-flex items-center gap-1 rounded-lg bg-rose-600 hover:bg-rose-500 px-3 py-1.5 text-xs font-semibold text-white"
                        >
                          <X className="h-3.5 w-3.5" />
                          Reject
                        </button>
                        <button
                          type="button"
                          onClick={() => act(approvalsApi.expire, req.request_uid, 'expire')}
                          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-1.5 text-xs text-slate-300"
                        >
                          <Clock className="h-3.5 w-3.5" />
                          Expire Now
                        </button>
                      </>
                    )}
                    {req.status === 'approved' && (
                      <button
                        type="button"
                        onClick={() => act(approvalsApi.executeApproved, req.request_uid, 'execute')}
                        className="inline-flex items-center gap-1 rounded-lg bg-sky-600 hover:bg-sky-500 px-3 py-1.5 text-xs font-semibold text-white"
                      >
                        <Play className="h-3.5 w-3.5" />
                        Execute Bound Action
                      </button>
                    )}
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

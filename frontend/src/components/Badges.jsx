import React from 'react'
import { AlertTriangle, CheckCircle2, ShieldAlert, ShieldCheck, Clock, XCircle } from 'lucide-react'

export function DecisionBadge({ decision }) {
  const d = (decision || '').toUpperCase()
  if (d === 'ALLOW') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2.5 py-0.5 text-xs font-semibold text-emerald-400 border border-emerald-500/30">
        <CheckCircle2 className="h-3.5 w-3.5" />
        ALLOW
      </span>
    )
  }
  if (d === 'BLOCK') {
    return (
      <span className="inline-flex items-center gap-1 rounded-md bg-rose-500/15 px-2.5 py-0.5 text-xs font-semibold text-rose-400 border border-rose-500/30">
        <ShieldAlert className="h-3.5 w-3.5" />
        BLOCK
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-md bg-amber-500/15 px-2.5 py-0.5 text-xs font-semibold text-amber-400 border border-amber-500/30">
      <AlertTriangle className="h-3.5 w-3.5" />
      REVIEW
    </span>
  )
}

export function RiskBadge({ score, level }) {
  const lvl = (level || 'low').toLowerCase()
  const styles = {
    low: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/25',
    medium: 'bg-amber-500/10 text-amber-400 border-amber-500/25',
    high: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    critical: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
  }
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-xs font-medium ${styles[lvl] || styles.low}`}>
      <span className="font-mono font-semibold">{score}</span>
      <span className="uppercase tracking-wider text-[10px]">{lvl}</span>
    </span>
  )
}

export function StatusBadge({ status }) {
  const s = (status || '').toLowerCase()
  const map = {
    active: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    executed: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    approved: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    consumed: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
    paused: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    pending: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    pending_approval: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    blocked: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
    rejected: 'bg-rose-500/15 text-rose-400 border-rose-500/30',
    terminated: 'bg-slate-600/25 text-slate-300 border-slate-600/40',
    expired: 'bg-slate-600/25 text-slate-400 border-slate-600/40',
  }
  return (
    <span className={`inline-flex items-center rounded-md border px-2 py-0.5 text-xs font-medium capitalize ${map[s] || 'bg-slate-700/30 text-slate-300 border-slate-700'}`}>
      {s.replace('_', ' ')}
    </span>
  )
}

export function EmptyState({ icon: Icon = ShieldCheck, title, description, action }) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-800 bg-[#0D1424]/60 px-6 py-12 text-center">
      <div className="mb-3 rounded-full bg-slate-800/70 p-3 text-sky-400">
        <Icon className="h-6 w-6" />
      </div>
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-slate-400">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  )
}

export function ConfirmModal({ open, title, message, confirmText = 'Confirm', danger = false, onConfirm, onCancel }) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 px-4">
      <div className="w-full max-w-md rounded-xl border border-slate-800 bg-[#11192C] p-6 shadow-2xl">
        <div className="flex items-start gap-3">
          <div className={`rounded-lg p-2 ${danger ? 'bg-rose-500/15 text-rose-400' : 'bg-sky-500/15 text-sky-400'}`}>
            {danger ? <XCircle className="h-5 w-5" /> : <Clock className="h-5 w-5" />}
          </div>
          <div>
            <h3 className="text-base font-semibold text-slate-100">{title}</h3>
            <p className="mt-1.5 text-sm text-slate-400">{message}</p>
          </div>
        </div>
        <div className="mt-6 flex justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg border border-slate-700 bg-slate-800/70 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={`rounded-lg px-4 py-2 text-xs font-semibold text-white ${
              danger ? 'bg-rose-600 hover:bg-rose-500' : 'bg-sky-600 hover:bg-sky-500'
            }`}
          >
            {confirmText}
          </button>
        </div>
      </div>
    </div>
  )
}

export function LoadingPanel({ label = 'Loading security telemetry...' }) {
  return (
    <div className="flex items-center justify-center rounded-xl border border-slate-800/80 bg-[#11192C] py-14">
      <div className="flex items-center gap-3 text-sm text-slate-400">
        <span className="h-4 w-4 animate-spin rounded-full border-2 border-sky-400 border-t-transparent" />
        {label}
      </div>
    </div>
  )
}

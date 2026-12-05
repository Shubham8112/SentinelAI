import React, { useEffect, useState } from 'react'
import { useOutletContext } from 'react-router-dom'
import { Play, RefreshCw, Shield, Terminal } from 'lucide-react'
import { firewallApi } from '../services/api'
import { DecisionBadge, EmptyState, LoadingPanel, RiskBadge, StatusBadge } from '../components/Badges'

export default function LiveMonitoringPage() {
  const { lastEvent } = useOutletContext() || {}
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)
  const [actionType, setActionType] = useState('command')
  const [operation, setOperation] = useState('git status')
  const [content, setContent] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [lastResult, setLastResult] = useState(null)
  const [error, setError] = useState('')

  const loadEvents = async () => {
    try {
      const res = await firewallApi.events({ limit: 50 })
      setEvents(res.data)
    } catch {
      // handled
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadEvents()
  }, [lastEvent])

  const handleSubmit = async (execute) => {
    setError('')
    setSubmitting(true)
    try {
      const parts = actionType === 'command' || actionType === 'package_install'
        ? operation.trim().split(/\s+/)
        : [operation.trim()]
      const payload = {
        action_type: actionType,
        operation: parts[0] || operation.trim(),
        arguments: actionType === 'command' || actionType === 'package_install' ? parts.slice(1) : [],
        content: actionType === 'file_create' || actionType === 'file_write' ? content : undefined,
      }
      const res = execute
        ? await firewallApi.execute(payload)
        : await firewallApi.evaluate(payload)
      setLastResult(res.data)
      await loadEvents()
    } catch (err) {
      setError(err.response?.data?.detail || 'Failed to process firewall request.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Live Runtime Monitoring & Command Interceptor</h1>
          <p className="text-xs text-slate-400">
            Test and observe real-time firewall interception across commands, filesystem paths, and network destinations.
          </p>
        </div>
        <button
          type="button"
          onClick={loadEvents}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-[#11192C] px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
        >
          <RefreshCw className="h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {/* Interactive Firewall Test Console */}
      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
        <div className="flex items-center gap-2 mb-4">
          <Terminal className="h-4 w-4 text-sky-400" />
          <h2 className="text-sm font-semibold text-slate-200">Interactive Agent Action Interceptor</h2>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Action Type</label>
            <select
              value={actionType}
              onChange={(e) => setActionType(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            >
              <option value="command">command</option>
              <option value="package_install">package_install</option>
              <option value="file_read">file_read</option>
              <option value="file_create">file_create</option>
              <option value="file_delete">file_delete</option>
              <option value="network_request">network_request</option>
            </select>
          </div>

          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Command / Path / URL</label>
            <input
              type="text"
              value={operation}
              onChange={(e) => setOperation(e.target.value)}
              placeholder="e.g. git status | npm install axios | .env | ../../etc/passwd | https://pastebin.com/raw"
              className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
        </div>

        {(actionType === 'file_create' || actionType === 'file_write') && (
          <div className="mt-3">
            <label className="block text-xs text-slate-400 mb-1">File Content</label>
            <textarea
              rows={3}
              value={content}
              onChange={(e) => setContent(e.target.value)}
              placeholder="console.log('Hello SentinelAI')"
              className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 font-mono text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={submitting}
            onClick={() => handleSubmit(false)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/15 px-3.5 py-2 text-xs font-semibold text-sky-300 hover:bg-sky-500/25 disabled:opacity-50"
          >
            <Shield className="h-3.5 w-3.5" />
            Evaluate Policy Only
          </button>
          <button
            type="button"
            disabled={submitting}
            onClick={() => handleSubmit(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3.5 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            Intercept & Execute in Sandbox
          </button>
          <div className="flex flex-wrap gap-1.5 ml-auto text-[11px]">
            {[
              { label: 'pwd', type: 'command', val: 'pwd' },
              { label: 'rm -rf /', type: 'command', val: 'rm -rf /' },
              { label: 'npm install', type: 'package_install', val: 'npm install express' },
              { label: '.env read', type: 'file_read', val: '.env' },
              { label: 'SSRF 169.254', type: 'network_request', val: 'http://169.254.169.254/latest/meta-data/' },
            ].map((preset) => (
              <button
                key={preset.label}
                type="button"
                onClick={() => {
                  setActionType(preset.type)
                  setOperation(preset.val)
                }}
                className="rounded border border-slate-700 bg-[#0A101F] px-2 py-1 text-slate-300 hover:border-sky-500/50"
              >
                {preset.label}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <div className="mt-3 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
            {error}
          </div>
        )}

        {lastResult && (
          <div className="mt-4 rounded-lg border border-slate-700 bg-[#0A101F] p-4 text-xs space-y-2">
            <div className="flex flex-wrap items-center gap-3">
              <DecisionBadge decision={lastResult.decision} />
              <RiskBadge score={lastResult.risk_score} level={lastResult.risk_level} />
              <StatusBadge status={lastResult.execution_status} />
              <span className="text-slate-400">
                Policy: <span className="text-slate-200">{lastResult.matched_policy_name || 'default'}</span>
              </span>
              {lastResult.approval_request_uid && (
                <span className="text-amber-400 font-mono">
                  Approval ID: {lastResult.approval_request_uid}
                </span>
              )}
            </div>
            <p className="text-slate-300 leading-relaxed">{lastResult.explanation}</p>
            {lastResult.execution_output && (
              <pre className="rounded bg-[#060B16] border border-slate-800 p-2.5 font-mono text-[11px] text-slate-300 overflow-x-auto whitespace-pre-wrap">
                {lastResult.execution_output}
              </pre>
            )}
          </div>
        )}
      </div>

      {/* Live Stream Table */}
      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
        <h2 className="text-sm font-semibold text-slate-200 mb-4">Intercepted Action Stream</h2>
        {loading ? (
          <LoadingPanel />
        ) : events.length === 0 ? (
          <EmptyState
            title="No Intercepted Events"
            description="Submit an action above or run a demo session to observe real-time runtime interception."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="pb-2.5 font-medium">Time</th>
                  <th className="pb-2.5 font-medium">Type</th>
                  <th className="pb-2.5 font-medium">Operation</th>
                  <th className="pb-2.5 font-medium">Decision</th>
                  <th className="pb-2.5 font-medium">Risk</th>
                  <th className="pb-2.5 font-medium">Status</th>
                  <th className="pb-2.5 font-medium">Mode</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {events.map((e) => (
                  <tr key={e.event_uid} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 text-slate-400 whitespace-nowrap">
                      {new Date(e.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 pr-3 text-sky-400 font-medium">{e.action_type}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200 max-w-xs truncate">
                      {e.target_operation}
                    </td>
                    <td className="py-2.5 pr-3">
                      <DecisionBadge decision={e.decision} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <RiskBadge score={e.risk_score} level={e.risk_level} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <StatusBadge status={e.execution_status} />
                    </td>
                    <td className="py-2.5 text-slate-400">{e.execution_mode}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

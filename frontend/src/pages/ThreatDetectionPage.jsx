import React, { useEffect, useState } from 'react'
import { Search, ShieldAlert } from 'lucide-react'
import { firewallApi } from '../services/api'
import { DecisionBadge, EmptyState, LoadingPanel, RiskBadge, StatusBadge } from '../components/Badges'

export default function ThreatDetectionPage() {
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)
  const [decision, setDecision] = useState('')
  const [riskLevel, setRiskLevel] = useState('')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState(null)

  const loadEvents = async () => {
    setLoading(true)
    try {
      const params = { limit: 150 }
      if (decision) params.decision = decision
      if (riskLevel) params.risk_level = riskLevel
      if (search.trim()) params.search = search.trim()
      const res = await firewallApi.events(params)
      setEvents(res.data)
    } catch {
      // handled
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadEvents()
  }, [decision, riskLevel])

  const handleSearch = (e) => {
    e.preventDefault()
    loadEvents()
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Threat Detection & Incident Explorer</h1>
        <p className="text-xs text-slate-400">
          Inspect blocked commands, secret access attempts, path traversal alerts, and explainable policy matches.
        </p>
      </div>

      {/* Filters */}
      <form onSubmit={handleSearch} className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-800 bg-[#11192C] p-4">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search operations, threat categories, explanations..."
            className="w-full rounded-lg border border-slate-700 bg-[#0A101F] pl-9 pr-3 py-2 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
          />
        </div>
        <select
          value={decision}
          onChange={(e) => setDecision(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
        >
          <option value="">All Decisions</option>
          <option value="BLOCK">BLOCK</option>
          <option value="REVIEW">REVIEW</option>
          <option value="ALLOW">ALLOW</option>
        </select>
        <select
          value={riskLevel}
          onChange={(e) => setRiskLevel(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
        >
          <option value="">All Risk Levels</option>
          <option value="critical">Critical (81–100)</option>
          <option value="high">High (61–80)</option>
          <option value="medium">Medium (31–60)</option>
          <option value="low">Low (0–30)</option>
        </select>
        <button
          type="submit"
          className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
        >
          Filter
        </button>
      </form>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-[#11192C] p-5">
          {loading ? (
            <LoadingPanel />
          ) : events.length === 0 ? (
            <EmptyState
              icon={ShieldAlert}
              title="No Matching Security Events"
              description="Adjust your filters or trigger agent actions to inspect threat telemetry."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="pb-2.5 font-medium">Operation</th>
                    <th className="pb-2.5 font-medium">Category</th>
                    <th className="pb-2.5 font-medium">Decision</th>
                    <th className="pb-2.5 font-medium">Risk</th>
                    <th className="pb-2.5 font-medium">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {events.map((evt) => (
                    <tr
                      key={evt.event_uid}
                      onClick={() => setSelected(evt)}
                      className={`cursor-pointer transition-colors ${
                        selected?.event_uid === evt.event_uid ? 'bg-sky-500/10' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-2.5 pr-3 font-mono text-slate-200 max-w-[220px] truncate">
                        {evt.target_operation}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-400">{evt.threat_category}</td>
                      <td className="py-2.5 pr-3">
                        <DecisionBadge decision={evt.decision} />
                      </td>
                      <td className="py-2.5 pr-3">
                        <RiskBadge score={evt.risk_score} level={evt.risk_level} />
                      </td>
                      <td className="py-2.5 text-slate-500 whitespace-nowrap">
                        {new Date(evt.timestamp).toLocaleString()}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Event Inspector */}
        <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
          <h2 className="text-sm font-semibold text-slate-200 mb-3">Threat Event Detail</h2>
          {!selected ? (
            <p className="text-xs text-slate-500">Select any event row to inspect matched policy, arguments, and risk explanation.</p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="flex items-center gap-2">
                <DecisionBadge decision={selected.decision} />
                <RiskBadge score={selected.risk_score} level={selected.risk_level} />
                <StatusBadge status={selected.execution_status} />
              </div>
              <div>
                <div className="text-slate-400">Event ID</div>
                <div className="font-mono text-slate-200">{selected.event_uid}</div>
              </div>
              <div>
                <div className="text-slate-400">Action Type</div>
                <div className="text-sky-400 font-medium">{selected.action_type}</div>
              </div>
              <div>
                <div className="text-slate-400">Target Operation</div>
                <div className="rounded bg-[#0A101F] border border-slate-800 p-2 font-mono text-slate-200 break-all">
                  {selected.target_operation}
                </div>
              </div>
              <div>
                <div className="text-slate-400">Matched Policy</div>
                <div className="text-slate-200">{selected.matched_policy_name || 'baseline'}</div>
              </div>
              <div>
                <div className="text-slate-400">Security Explanation</div>
                <p className="text-slate-300 leading-relaxed">{selected.explanation}</p>
              </div>
              {selected.execution_output && (
                <div>
                  <div className="text-slate-400 mb-1">Execution / Block Output</div>
                  <pre className="rounded bg-[#060B16] border border-slate-800 p-2.5 font-mono text-[11px] text-slate-300 whitespace-pre-wrap">
                    {selected.execution_output}
                  </pre>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  )
}

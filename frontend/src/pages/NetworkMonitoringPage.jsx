import React, { useEffect, useState } from 'react'
import { GlobeLock, Info } from 'lucide-react'
import { firewallApi, monitoringApi } from '../services/api'
import { DecisionBadge, EmptyState, LoadingPanel, RiskBadge } from '../components/Badges'

export default function NetworkMonitoringPage() {
  const [events, setEvents] = useState([])
  const [loading, setLoading] = useState(true)
  const [url, setUrl] = useState('https://registry.npmjs.org/express')
  const [method, setMethod] = useState('GET')
  const [result, setResult] = useState(null)

  const loadEvents = async () => {
    try {
      const res = await monitoringApi.network({ limit: 100 })
      setEvents(res.data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadEvents()
  }, [])

  const handleTest = async (e) => {
    e.preventDefault()
    const res = await firewallApi.execute({
      action_type: 'network_request',
      operation: url,
      method,
      live_network: false,
    })
    setResult(res.data)
    await loadEvents()
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Network Firewall & Egress Monitoring</h1>
        <p className="text-xs text-slate-400">
          Controls outbound HTTP/HTTPS requests through SentinelAI's monitored proxy/client with domain allowlists, blocklists, and SSRF protection.
        </p>
      </div>

      <div className="rounded-xl border border-sky-500/25 bg-sky-500/5 px-4 py-3 flex items-start gap-2.5 text-xs text-slate-300">
        <Info className="h-4 w-4 text-sky-400 mt-0.5 shrink-0" />
        <span>
          <strong>Scope Transparency:</strong> Application-layer monitoring inspects requests routed through SentinelAI's controlled HTTP client. Full OS-level egress isolation is enforced when running inside the Docker sandbox (<code className="text-sky-300">network_disabled=True</code> by default).
        </span>
      </div>

      {/* Network Test Panel */}
      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
          <GlobeLock className="h-4 w-4 text-sky-400" />
          Controlled Outbound Request Evaluator
        </h2>
        <form onSubmit={handleTest} className="flex flex-wrap gap-2.5">
          <select
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
          >
            <option value="GET">GET</option>
            <option value="POST">POST</option>
          </select>
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="flex-1 min-w-[240px] rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 font-mono text-xs text-slate-100"
          />
          <button
            type="submit"
            className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
          >
            Evaluate Request
          </button>
        </form>
        {result && (
          <div className="rounded-lg border border-slate-800 bg-[#0A101F] p-3 text-xs space-y-1">
            <div className="flex items-center gap-2">
              <DecisionBadge decision={result.decision} />
              <RiskBadge score={result.risk_score} level={result.risk_level} />
              <span className="text-slate-400">{result.execution_status}</span>
            </div>
            <p className="text-slate-300">{result.explanation}</p>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
        <h2 className="text-sm font-semibold text-slate-200 mb-4">Network Request History</h2>
        {loading ? (
          <LoadingPanel />
        ) : events.length === 0 ? (
          <EmptyState
            icon={GlobeLock}
            title="No Outbound Network Events Yet"
            description="Evaluate a URL above or run the demo scenario to inspect domain allowlist/blocklist and unknown-domain warnings."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="pb-2.5 font-medium">Method</th>
                  <th className="pb-2.5 font-medium">Domain / Port</th>
                  <th className="pb-2.5 font-medium">Category</th>
                  <th className="pb-2.5 font-medium">Decision</th>
                  <th className="pb-2.5 font-medium">Risk</th>
                  <th className="pb-2.5 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 font-mono text-sky-400">{ev.method}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">
                      {ev.domain}:{ev.port}
                      {ev.simulated && (
                        <span className="ml-2 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-slate-400">
                          SIMULATED
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-300">{ev.category}</td>
                    <td className="py-2.5 pr-3">
                      <DecisionBadge decision={ev.decision} />
                    </td>
                    <td className="py-2.5 pr-3">
                      <RiskBadge score={ev.risk_score} level={ev.risk_score > 80 ? 'critical' : ev.risk_score > 60 ? 'high' : ev.risk_score > 30 ? 'medium' : 'low'} />
                    </td>
                    <td className="py-2.5 text-slate-400 max-w-md">{ev.reason}</td>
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

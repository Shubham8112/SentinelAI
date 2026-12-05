import React, { useEffect, useState } from 'react'
import { useOutletContext, Link } from 'react-router-dom'
import {
  Activity,
  AlertTriangle,
  Bot,
  CheckCircle2,
  Clock,
  Globe,
  Play,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { agentsApi, dashboardApi } from '../services/api'
import { DecisionBadge, EmptyState, LoadingPanel, RiskBadge } from '../components/Badges'

const RISK_COLORS = {
  low: '#10B981',
  medium: '#F59E0B',
  high: '#F97316',
  critical: '#F43F5E',
}

export default function DashboardPage() {
  const { lastEvent } = useOutletContext() || {}
  const [summary, setSummary] = useState(null)
  const [activity, setActivity] = useState({ series: [], timeline: [] })
  const [distribution, setDistribution] = useState({ risk_distribution: [], threat_categories: [] })
  const [loading, setLoading] = useState(true)
  const [demoLoading, setDemoLoading] = useState(false)
  const [banner, setBanner] = useState('')

  const fetchAll = async () => {
    try {
      const [sRes, aRes, dRes] = await Promise.all([
        dashboardApi.summary(),
        dashboardApi.activity(),
        dashboardApi.threatDistribution(),
      ])
      setSummary(sRes.data)
      setActivity(aRes.data)
      setDistribution(dRes.data)
    } catch {
      // handled gracefully
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchAll()
  }, [lastEvent])

  const handleQuickDemo = async () => {
    setDemoLoading(true)
    setBanner('')
    try {
      const sessRes = await agentsApi.createSession({})
      const demoRes = await agentsApi.runDemo(sessRes.data.id)
      setBanner(
        `Built-in Student Management App Demo completed: ${demoRes.data.total_steps} actions evaluated (${demoRes.data.allowed} allowed, ${demoRes.data.blocked} blocked, ${demoRes.data.review} pending review).`
      )
      await fetchAll()
    } catch (err) {
      setBanner(err.response?.data?.detail || 'Failed to launch demo scenario.')
    } finally {
      setDemoLoading(false)
    }
  }

  if (loading) return <LoadingPanel label="Loading SentinelAI Security Operations Center..." />

  const allowVsBlockData = [
    { name: 'Allowed', count: summary?.allowed_actions || 0, fill: '#10B981' },
    { name: 'Blocked', count: summary?.blocked_actions || 0, fill: '#F43F5E' },
    { name: 'Review', count: summary?.review_actions || 0, fill: '#F59E0B' },
  ]

  const hasData = (summary?.total_actions || 0) > 0

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Security Operations Dashboard</h1>
          <p className="text-xs text-slate-400">
            Real-time runtime telemetry across local AI coding agent commands, files, and outbound network requests.
          </p>
        </div>
        <div className="flex items-center gap-2.5">
          <button
            type="button"
            onClick={handleQuickDemo}
            disabled={demoLoading}
            className="inline-flex items-center gap-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 px-4 py-2 text-xs font-semibold text-white transition-colors"
          >
            <Play className="h-3.5 w-3.5" />
            {demoLoading ? 'Running Demo Scenario...' : 'Run Built-in Attack & Dev Demo'}
          </button>
          <Link
            to="/live-monitoring"
            className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#11192C] hover:bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200"
          >
            <Activity className="h-3.5 w-3.5 text-sky-400" />
            Inspect Action
          </Link>
        </div>
      </div>

      {banner && (
        <div className="rounded-xl border border-sky-500/30 bg-sky-500/10 px-4 py-3 text-xs text-sky-300">
          {banner}
        </div>
      )}

      {/* KPI Row */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-6">
        <KpiCard title="Total Actions" value={summary?.total_actions ?? 0} icon={Activity} accent="text-sky-400" />
        <KpiCard title="Allowed" value={summary?.allowed_actions ?? 0} icon={CheckCircle2} accent="text-emerald-400" />
        <KpiCard title="Blocked" value={summary?.blocked_actions ?? 0} icon={ShieldAlert} accent="text-rose-400" />
        <KpiCard title="Pending Approvals" value={summary?.pending_approvals ?? 0} icon={Clock} accent="text-amber-400" />
        <KpiCard title="Critical Threats" value={summary?.critical_threats ?? 0} icon={AlertTriangle} accent="text-rose-400" />
        <KpiCard
          title="Agent Status"
          value={(summary?.agent_status || 'idle').toUpperCase()}
          sub={`${summary?.active_sessions || 0} active session(s)`}
          icon={Bot}
          accent="text-cyan-400"
          isText
        />
      </div>

      {!hasData ? (
        <EmptyState
          icon={ShieldCheck}
          title="No AI Agent Activity Recorded Yet"
          description="Launch the built-in Student Management App demo scenario above, or evaluate commands in Live Monitoring to populate real-time firewall telemetry."
          action={
            <button
              type="button"
              onClick={handleQuickDemo}
              className="inline-flex items-center gap-2 rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
            >
              <Play className="h-3.5 w-3.5" />
              Run Built-in Demo Scenario
            </button>
          }
        />
      ) : (
        <>
          {/* Charts Grid */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
              <h2 className="text-sm font-semibold text-slate-200 mb-4">Security Events Over Time</h2>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={activity.series}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="time" stroke="#64748B" fontSize={11} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: '#0A101F', borderColor: '#1E293B', fontSize: 12 }} />
                    <Area type="monotone" dataKey="allowed" stackId="1" stroke="#10B981" fill="#10B981" fillOpacity={0.25} />
                    <Area type="monotone" dataKey="review" stackId="1" stroke="#F59E0B" fill="#F59E0B" fillOpacity={0.25} />
                    <Area type="monotone" dataKey="blocked" stackId="1" stroke="#F43F5E" fill="#F43F5E" fillOpacity={0.3} />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
              <h2 className="text-sm font-semibold text-slate-200 mb-4">Allowed vs Blocked Actions</h2>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={allowVsBlockData}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                    <XAxis dataKey="name" stroke="#64748B" fontSize={12} />
                    <YAxis stroke="#64748B" fontSize={11} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: '#0A101F', borderColor: '#1E293B', fontSize: 12 }} />
                    <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                      {allowVsBlockData.map((entry) => (
                        <Cell key={entry.name} fill={entry.fill} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
              <h2 className="text-sm font-semibold text-slate-200 mb-4">Risk Score Distribution</h2>
              <div className="h-64 flex items-center">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={distribution.risk_distribution}
                      dataKey="count"
                      nameKey="level"
                      cx="50%"
                      cy="50%"
                      innerRadius={55}
                      outerRadius={85}
                      paddingAngle={3}
                    >
                      {distribution.risk_distribution.map((item) => (
                        <Cell key={item.level} fill={RISK_COLORS[item.level] || '#38BDF8'} />
                      ))}
                    </Pie>
                    <Tooltip contentStyle={{ backgroundColor: '#0A101F', borderColor: '#1E293B', fontSize: 12 }} />
                  </PieChart>
                </ResponsiveContainer>
                <div className="space-y-2 pr-4">
                  {distribution.risk_distribution.map((item) => (
                    <div key={item.level} className="flex items-center gap-2 text-xs">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: RISK_COLORS[item.level] }}
                      />
                      <span className="capitalize text-slate-300 w-16">{item.level}</span>
                      <span className="font-mono font-semibold text-slate-100">{item.count}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
              <h2 className="text-sm font-semibold text-slate-200 mb-4">Threat Category Breakdown</h2>
              {distribution.threat_categories.length === 0 ? (
                <div className="flex h-64 items-center justify-center text-xs text-slate-500">
                  No threat categories triggered yet.
                </div>
              ) : (
                <div className="h-64">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={distribution.threat_categories} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                      <XAxis type="number" stroke="#64748B" fontSize={11} allowDecimals={false} />
                      <YAxis type="category" dataKey="category" stroke="#94A3B8" fontSize={11} width={150} />
                      <Tooltip contentStyle={{ backgroundColor: '#0A101F', borderColor: '#1E293B', fontSize: 12 }} />
                      <Bar dataKey="count" fill="#38BDF8" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>
          </div>

          {/* Incidents + Network Summary + Timeline */}
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <div className="xl:col-span-2 rounded-xl border border-slate-800 bg-[#11192C] p-5">
              <div className="flex items-center justify-between mb-4">
                <h2 className="text-sm font-semibold text-slate-200">Recent Security Incidents</h2>
                <Link to="/threat-detection" className="text-xs text-sky-400 hover:text-sky-300">
                  View all threats
                </Link>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-slate-800 text-slate-400">
                    <tr>
                      <th className="pb-2.5 font-medium">Operation</th>
                      <th className="pb-2.5 font-medium">Category</th>
                      <th className="pb-2.5 font-medium">Decision</th>
                      <th className="pb-2.5 font-medium">Risk</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {(summary?.recent_incidents || []).map((inc) => (
                      <tr key={inc.event_uid} className="hover:bg-slate-800/30">
                        <td className="py-2.5 pr-3 font-mono text-slate-200 max-w-xs truncate">
                          {inc.target_operation}
                        </td>
                        <td className="py-2.5 pr-3 text-slate-400">{inc.threat_category}</td>
                        <td className="py-2.5 pr-3">
                          <DecisionBadge decision={inc.decision} />
                        </td>
                        <td className="py-2.5">
                          <RiskBadge score={inc.risk_score} level={inc.risk_level} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="space-y-4">
              <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
                <div className="flex items-center gap-2 mb-3">
                  <Globe className="h-4 w-4 text-sky-400" />
                  <h2 className="text-sm font-semibold text-slate-200">Network Activity Summary</h2>
                </div>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="rounded-lg bg-[#0A101F] border border-slate-800 p-3">
                    <div className="text-slate-400">Total Requests</div>
                    <div className="mt-1 text-lg font-bold text-slate-100">
                      {summary?.network_summary?.total ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg bg-[#0A101F] border border-slate-800 p-3">
                    <div className="text-slate-400">Blocked / SSRF</div>
                    <div className="mt-1 text-lg font-bold text-rose-400">
                      {summary?.network_summary?.blocked ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg bg-[#0A101F] border border-slate-800 p-3">
                    <div className="text-slate-400">Unknown Review</div>
                    <div className="mt-1 text-lg font-bold text-amber-400">
                      {summary?.network_summary?.review ?? 0}
                    </div>
                  </div>
                  <div className="rounded-lg bg-[#0A101F] border border-slate-800 p-3">
                    <div className="text-slate-400">Allowlisted</div>
                    <div className="mt-1 text-lg font-bold text-emerald-400">
                      {summary?.network_summary?.allowed ?? 0}
                    </div>
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
                <h2 className="text-sm font-semibold text-slate-200 mb-3">Command Activity Timeline</h2>
                <div className="space-y-2.5 max-h-56 overflow-y-auto pr-1">
                  {activity.timeline.slice(0, 8).map((item) => (
                    <div
                      key={item.event_uid}
                      className="flex items-center justify-between rounded-lg bg-[#0A101F] border border-slate-800/80 px-3 py-2 text-xs"
                    >
                      <div className="min-w-0 pr-2">
                        <div className="font-mono text-slate-200 truncate">{item.target_operation}</div>
                        <div className="text-[11px] text-slate-500">
                          {item.action_type} · {new Date(item.timestamp).toLocaleTimeString()}
                        </div>
                      </div>
                      <DecisionBadge decision={item.decision} />
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </>
      )}
    </div>
  )
}

function KpiCard({ title, value, sub, icon: Icon, accent, isText = false }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#11192C] p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-slate-400">{title}</span>
        <Icon className={`h-4 w-4 ${accent}`} />
      </div>
      <div className={`mt-2 ${isText ? 'text-base' : 'text-2xl'} font-bold text-slate-100`}>
        {value}
      </div>
      {sub && <div className="mt-0.5 text-[11px] text-slate-500">{sub}</div>}
    </div>
  )
}

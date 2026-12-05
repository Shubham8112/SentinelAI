import React, { useEffect, useState } from 'react'
import { Bot, Pause, Play, Plus, Square, Terminal } from 'lucide-react'
import { agentsApi } from '../services/api'
import { ConfirmModal, DecisionBadge, EmptyState, LoadingPanel, RiskBadge, StatusBadge } from '../components/Badges'

export default function AgentSessionsPage() {
  const [agents, setAgents] = useState([])
  const [sessions, setSessions] = useState([])
  const [selectedAgentId, setSelectedAgentId] = useState('')
  const [selectedSession, setSelectedSession] = useState(null)
  const [sessionEvents, setSessionEvents] = useState([])
  const [demoResult, setDemoResult] = useState(null)
  const [loading, setLoading] = useState(true)
  const [busyId, setBusyId] = useState(null)
  const [confirmStop, setConfirmStop] = useState(null)

  const loadData = async () => {
    try {
      const [aRes, sRes] = await Promise.all([agentsApi.listAgents(), agentsApi.listSessions()])
      setAgents(aRes.data)
      setSessions(sRes.data)
      if (!selectedAgentId && aRes.data.length > 0) {
        setSelectedAgentId(String(aRes.data[0].id))
      }
    } catch {
      // handled
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadData()
  }, [])

  const handleStartSession = async () => {
    setBusyId('create')
    try {
      const res = await agentsApi.createSession({
        agent_id: selectedAgentId ? Number(selectedAgentId) : undefined,
      })
      await loadData()
      await inspectSession(res.data)
    } finally {
      setBusyId(null)
    }
  }

  const inspectSession = async (sess) => {
    setSelectedSession(sess)
    try {
      const evRes = await agentsApi.getSessionEvents(sess.id)
      setSessionEvents(evRes.data)
    } catch {
      setSessionEvents([])
    }
  }

  const handleAction = async (id, fn) => {
    setBusyId(id)
    try {
      const res = await fn(id)
      await loadData()
      if (selectedSession?.id === id) {
        await inspectSession(res.data)
      }
    } finally {
      setBusyId(null)
    }
  }

  const handleRunDemo = async (sess) => {
    setBusyId(`demo-${sess.id}`)
    setDemoResult(null)
    try {
      const res = await agentsApi.runDemo(sess.id)
      setDemoResult(res.data)
      await loadData()
      await inspectSession(sess)
    } finally {
      setBusyId(null)
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-xl font-bold text-slate-100">Agent Session Management</h1>
          <p className="text-xs text-slate-400">
            Launch, pause, terminate, and inspect local AI coding agent sessions confined to the sandbox workspace.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={selectedAgentId}
            onChange={(e) => setSelectedAgentId(e.target.value)}
            className="rounded-lg border border-slate-700 bg-[#11192C] px-3 py-2 text-xs text-slate-100"
          >
            {agents.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.agent_type})
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={busyId === 'create'}
            onClick={handleStartSession}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 px-3.5 py-2 text-xs font-semibold text-white"
          >
            <Plus className="h-3.5 w-3.5" />
            Start Agent Session
          </button>
        </div>
      </div>

      {demoResult && (
        <div className="rounded-xl border border-sky-500/30 bg-[#11192C] p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-sky-400">
              Demo Scenario Complete: {demoResult.scenario}
            </h2>
            <span className="text-xs text-slate-400">
              {demoResult.allowed} Allowed · {demoResult.review} Review · {demoResult.blocked} Blocked
            </span>
          </div>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
            {demoResult.steps.map((st) => (
              <div key={st.step_number} className="rounded-lg border border-slate-800 bg-[#0A101F] p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-200">
                    {st.step_number}. {st.title}
                  </span>
                  <DecisionBadge decision={st.decision} />
                </div>
                <div className="mt-1 font-mono text-[11px] text-slate-400 truncate">
                  {st.action_type}: {st.operation}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
        {loading ? (
          <LoadingPanel />
        ) : sessions.length === 0 ? (
          <EmptyState
            icon={Bot}
            title="No Agent Sessions Started"
            description="Start an AI coding agent session above to monitor commands, files, and run the built-in demo scenario."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="pb-2.5 font-medium">Session ID</th>
                  <th className="pb-2.5 font-medium">Agent</th>
                  <th className="pb-2.5 font-medium">Status</th>
                  <th className="pb-2.5 font-medium">Actions (A / B / R)</th>
                  <th className="pb-2.5 font-medium">Max Risk</th>
                  <th className="pb-2.5 font-medium">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {sessions.map((s) => (
                  <tr
                    key={s.id}
                    onClick={() => inspectSession(s)}
                    className={`cursor-pointer ${
                      selectedSession?.id === s.id ? 'bg-sky-500/10' : 'hover:bg-slate-800/30'
                    }`}
                  >
                    <td className="py-3 pr-3 font-mono text-sky-400">{s.session_uid}</td>
                    <td className="py-3 pr-3 text-slate-200">{s.agent_name}</td>
                    <td className="py-3 pr-3">
                      <StatusBadge status={s.status} />
                    </td>
                    <td className="py-3 pr-3 font-mono text-slate-300">
                      {s.total_actions} ({s.allowed_actions} / {s.blocked_actions} / {s.review_actions})
                    </td>
                    <td className="py-3 pr-3">
                      <RiskBadge score={s.max_risk_score} level={s.risk_level} />
                    </td>
                    <td className="py-3" onClick={(e) => e.stopPropagation()}>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {s.status === 'active' && (
                          <>
                            <button
                              type="button"
                              disabled={busyId === `demo-${s.id}`}
                              onClick={() => handleRunDemo(s)}
                              className="inline-flex items-center gap-1 rounded bg-sky-600/20 border border-sky-500/40 px-2 py-1 text-[11px] font-medium text-sky-300 hover:bg-sky-600/30"
                            >
                              <Terminal className="h-3 w-3" />
                              {busyId === `demo-${s.id}` ? 'Running...' : 'Run Demo'}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleAction(s.id, agentsApi.pauseSession)}
                              className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-[11px] text-amber-300 hover:bg-amber-500/20"
                            >
                              <Pause className="h-3 w-3" />
                              Pause
                            </button>
                          </>
                        )}
                        {s.status === 'paused' && (
                          <button
                            type="button"
                            onClick={() => handleAction(s.id, agentsApi.resumeSession)}
                            className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-[11px] text-emerald-300 hover:bg-emerald-500/20"
                          >
                            <Play className="h-3 w-3" />
                            Resume
                          </button>
                        )}
                        {s.status !== 'terminated' && (
                          <button
                            type="button"
                            onClick={() => setConfirmStop(s)}
                            className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300 hover:bg-rose-500/20"
                          >
                            <Square className="h-3 w-3" />
                            Stop
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {selectedSession && (
        <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-slate-200">
              Session History — <span className="font-mono text-sky-400">{selectedSession.session_uid}</span>
            </h2>
            <span className="text-xs text-slate-500 font-mono truncate max-w-md">
              Workspace: {selectedSession.workspace_path}
            </span>
          </div>
          {sessionEvents.length === 0 ? (
            <p className="text-xs text-slate-500">No actions recorded in this session yet. Click "Run Demo" to simulate agent activity.</p>
          ) : (
            <div className="space-y-2">
              {sessionEvents.map((ev) => (
                <div
                  key={ev.event_uid}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#0A101F] px-3.5 py-2.5 text-xs"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2">
                      <span className="text-sky-400 font-medium">{ev.action_type}</span>
                      <span className="font-mono text-slate-200 truncate">{ev.target_operation}</span>
                    </div>
                    <div className="mt-1 text-[11px] text-slate-400">{ev.explanation}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <DecisionBadge decision={ev.decision} />
                    <RiskBadge score={ev.risk_score} level={ev.risk_level} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      <ConfirmModal
        open={Boolean(confirmStop)}
        title="Terminate Agent Session?"
        message={`Stopping session ${confirmStop?.session_uid} permanently terminates it and prevents any further agent actions.`}
        confirmText="Terminate Session"
        danger
        onCancel={() => setConfirmStop(null)}
        onConfirm={async () => {
          const target = confirmStop
          setConfirmStop(null)
          await handleAction(target.id, agentsApi.stopSession)
        }}
      />
    </div>
  )
}

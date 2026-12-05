import React, { useEffect, useState } from 'react'
import { FileLock2, FolderTree, ShieldAlert } from 'lucide-react'
import { firewallApi, monitoringApi } from '../services/api'
import { DecisionBadge, EmptyState, LoadingPanel } from '../components/Badges'

export default function FilesystemProtectionPage() {
  const [events, setEvents] = useState([])
  const [workspace, setWorkspace] = useState({ workspace_root: '', files: [] })
  const [loading, setLoading] = useState(true)
  const [testPath, setTestPath] = useState('.env')
  const [testOp, setTestOp] = useState('file_read')
  const [testResult, setTestResult] = useState(null)

  const loadData = async () => {
    try {
      const [evRes, wsRes] = await Promise.all([
        monitoringApi.filesystem({ limit: 100 }),
        monitoringApi.workspaceFiles(),
      ])
      setEvents(evRes.data)
      setWorkspace(wsRes.data)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    loadData()
  }, [])

  const runPathCheck = async (e) => {
    e.preventDefault()
    const res = await firewallApi.execute({
      action_type: testOp,
      operation: testPath,
      content: testOp === 'file_create' ? '// test workspace file\n' : undefined,
    })
    setTestResult(res.data)
    await loadData()
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Filesystem Protection & Workspace Boundary</h1>
        <p className="text-xs text-slate-400">
          Resolves symbolic links before authorization, blocks directory traversal, and protects secrets (.env, SSH keys, credentials).
        </p>
      </div>

      {/* Workspace Root & Path Tester */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-[#11192C] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
              <FileLock2 className="h-4 w-4 text-sky-400" />
              Controlled Filesystem Guard Tester
            </h2>
            <span className="text-[11px] font-mono text-slate-400 truncate max-w-xs">
              Root: {workspace.workspace_root || 'loading...'}
            </span>
          </div>

          <form onSubmit={runPathCheck} className="flex flex-wrap gap-2.5">
            <select
              value={testOp}
              onChange={(e) => setTestOp(e.target.value)}
              className="rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
            >
              <option value="file_read">Read</option>
              <option value="file_create">Create / Write</option>
              <option value="file_delete">Delete</option>
            </select>
            <input
              type="text"
              value={testPath}
              onChange={(e) => setTestPath(e.target.value)}
              placeholder="e.g. .env | ../../etc/passwd | src/demo.js"
              className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 font-mono text-xs text-slate-100"
            />
            <button
              type="submit"
              className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
            >
              Test Access
            </button>
          </form>

          {testResult && (
            <div className="rounded-lg border border-slate-800 bg-[#0A101F] p-3 text-xs space-y-1.5">
              <div className="flex items-center gap-2">
                <DecisionBadge decision={testResult.decision} />
                <span className="font-mono text-slate-300">{testResult.execution_status}</span>
              </div>
              <p className="text-slate-300">{testResult.explanation}</p>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2 mb-3">
            <FolderTree className="h-4 w-4 text-sky-400" />
            Sandboxed Workspace Files
          </h2>
          {workspace.files.length === 0 ? (
            <p className="text-xs text-slate-500">Workspace directory is currently empty.</p>
          ) : (
            <div className="space-y-1.5 max-h-44 overflow-y-auto">
              {workspace.files.map((f) => (
                <div
                  key={f.path}
                  className="flex items-center justify-between rounded bg-[#0A101F] border border-slate-800 px-2.5 py-1.5 text-xs font-mono"
                >
                  <span className="text-slate-200 truncate">{f.path}</span>
                  <span className="text-slate-500 ml-2">{f.size_bytes} B</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* File Access Log Table */}
      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5">
        <h2 className="text-sm font-semibold text-slate-200 mb-4">Filesystem Access Events</h2>
        {loading ? (
          <LoadingPanel />
        ) : events.length === 0 ? (
          <EmptyState
            icon={ShieldAlert}
            title="No Filesystem Events Recorded"
            description="Run the demo scenario or test a file operation above to inspect workspace boundary enforcement."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="pb-2.5 font-medium">Operation</th>
                  <th className="pb-2.5 font-medium">Requested Path</th>
                  <th className="pb-2.5 font-medium">Security Flags</th>
                  <th className="pb-2.5 font-medium">Decision</th>
                  <th className="pb-2.5 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {events.map((ev) => (
                  <tr key={ev.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 uppercase text-sky-400 font-semibold">{ev.operation}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{ev.requested_path}</td>
                    <td className="py-2.5 pr-3">
                      <div className="flex flex-wrap gap-1">
                        {ev.is_protected_file && (
                          <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-400 border border-rose-500/30">
                            PROTECTED
                          </span>
                        )}
                        {ev.is_traversal_attempt && (
                          <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[10px] text-rose-400 border border-rose-500/30">
                            TRAVERSAL
                          </span>
                        )}
                        {ev.is_symlink && (
                          <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-[10px] text-amber-400 border border-amber-500/30">
                            SYMLINK
                          </span>
                        )}
                        {!ev.is_protected_file && !ev.is_traversal_attempt && !ev.is_symlink && (
                          <span className="text-slate-500">clean</span>
                        )}
                      </div>
                    </td>
                    <td className="py-2.5 pr-3">
                      <DecisionBadge decision={ev.decision} />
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

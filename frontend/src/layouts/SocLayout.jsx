import React, { useEffect, useState } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import {
  Activity,
  Bot,
  BrainCircuit,
  CheckSquare,
  FileLock2,
  FileSearch,
  GlobeLock,
  LayoutDashboard,
  LogOut,
  Menu,
  Radio,
  Settings,
  Shield,
  ShieldAlert,
  SlidersHorizontal,
  User,
  X,
} from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { dashboardApi } from '../services/api'
import { useWebSocketEvents } from '../hooks/useWebSocketEvents'

const NAV_GROUPS = [
  {
    label: 'Overview',
    items: [
      { to: '/', label: 'Dashboard', icon: LayoutDashboard },
      { to: '/live-monitoring', label: 'Live Monitoring', icon: Activity },
      { to: '/threat-detection', label: 'Threat Detection', icon: ShieldAlert },
    ],
  },
  {
    label: 'Runtime Controls',
    items: [
      { to: '/sessions', label: 'Agent Sessions', icon: Bot },
      { to: '/approvals', label: 'Approval Center', icon: CheckSquare },
      { to: '/policies', label: 'Security Policies', icon: SlidersHorizontal },
    ],
  },
  {
    label: 'Protection & Telemetry',
    items: [
      { to: '/filesystem', label: 'Filesystem Protection', icon: FileLock2 },
      { to: '/network', label: 'Network Monitoring', icon: GlobeLock },
      { to: '/ai-risk', label: 'AI Risk Analysis', icon: BrainCircuit },
    ],
  },
  {
    label: 'Governance',
    items: [
      { to: '/audit-logs', label: 'Audit Logs', icon: FileSearch },
      { to: '/settings', label: 'Settings', icon: Settings },
    ],
  },
]

export default function SocLayout() {
  const { user, logout } = useAuth()
  const navigate = useNavigate()
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const [pendingCount, setPendingCount] = useState(0)
  const [sandboxMode, setSandboxMode] = useState('simulation')
  const { connected, lastEvent } = useWebSocketEvents(true)

  const refreshHeaderStats = async () => {
    try {
      const res = await dashboardApi.summary()
      setPendingCount(res.data.pending_approvals || 0)
      setSandboxMode(res.data.sandbox_mode || 'simulation')
    } catch {
      // ignore transient errors
    }
  }

  useEffect(() => {
    refreshHeaderStats()
  }, [lastEvent])

  const handleLogout = () => {
    logout()
    navigate('/login')
  }

  return (
    <div className="min-h-screen bg-[#060B16] text-slate-100 flex">
      {/* Mobile Sidebar Backdrop */}
      {sidebarOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 lg:hidden"
          onClick={() => setSidebarOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 transform border-r border-slate-800/80 bg-[#0A101F] transition-transform duration-200 lg:static lg:translate-x-0 flex flex-col ${
          sidebarOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex h-16 items-center justify-between border-b border-slate-800/80 px-5">
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-sky-500/15 border border-sky-500/30 text-sky-400">
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <div className="text-sm font-bold tracking-wide text-slate-100">SentinelAI</div>
              <div className="text-[10px] uppercase tracking-wider text-sky-400/80">Runtime Firewall</div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setSidebarOpen(false)}
            className="text-slate-400 hover:text-slate-200 lg:hidden"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="px-3 mb-2 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
                {group.label}
              </div>
              <div className="space-y-1">
                {group.items.map((item) => {
                  const Icon = item.icon
                  return (
                    <NavLink
                      key={item.to}
                      to={item.to}
                      end={item.to === '/'}
                      onClick={() => setSidebarOpen(false)}
                      className={({ isActive }) =>
                        `flex items-center justify-between rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
                          isActive
                            ? 'bg-sky-500/15 text-sky-400 border border-sky-500/25'
                            : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-200 border border-transparent'
                        }`
                      }
                    >
                      <span className="flex items-center gap-2.5">
                        <Icon className="h-4 w-4" />
                        {item.label}
                      </span>
                      {item.to === '/approvals' && pendingCount > 0 && (
                        <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-[11px] font-semibold text-amber-400 border border-amber-500/30">
                          {pendingCount}
                        </span>
                      )}
                    </NavLink>
                  )
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="border-t border-slate-800/80 p-4">
          <div className="rounded-lg bg-[#11192C] border border-slate-800 p-3">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-400">Sandbox Mode</span>
              <span
                className={`font-semibold uppercase text-[10px] px-2 py-0.5 rounded ${
                  sandboxMode === 'docker'
                    ? 'bg-emerald-500/15 text-emerald-400'
                    : 'bg-amber-500/15 text-amber-400'
                }`}
              >
                {sandboxMode}
              </span>
            </div>
            <p className="mt-1.5 text-[11px] text-slate-500 leading-relaxed">
              {sandboxMode === 'docker'
                ? 'Container isolation active (non-root, cap_drop=ALL).'
                : 'Simulation fallback active (Docker daemon offline).'}
            </p>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar */}
        <header className="sticky top-0 z-20 flex h-16 items-center justify-between border-b border-slate-800/80 bg-[#0A101F]/90 backdrop-blur px-4 lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="rounded-lg border border-slate-800 p-2 text-slate-400 hover:text-slate-200 lg:hidden"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="hidden sm:block">
              <p className="text-xs text-slate-400">
                Runtime Security for Autonomous AI Coding Agents
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <div
              className={`flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-medium ${
                connected
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-400'
                  : 'border-slate-700 bg-slate-800/60 text-slate-400'
              }`}
            >
              <Radio className={`h-3.5 w-3.5 ${connected ? 'animate-pulse' : ''}`} />
              {connected ? 'Live Stream Active' : 'Stream Connecting'}
            </div>

            <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-[#11192C] px-3 py-1.5">
              <User className="h-4 w-4 text-sky-400" />
              <div className="text-xs">
                <span className="font-semibold text-slate-200">{user?.username}</span>
                <span className="ml-1.5 rounded bg-slate-800 px-1.5 py-0.5 text-[10px] uppercase text-sky-400">
                  {user?.role}
                </span>
              </div>
            </div>

            <button
              type="button"
              onClick={handleLogout}
              title="Sign Out"
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-[#11192C] px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-rose-500/40 hover:text-rose-400 transition-colors"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden md:inline">Logout</span>
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 overflow-y-auto">
          <Outlet context={{ lastEvent }} />
        </main>
      </div>
    </div>
  )
}

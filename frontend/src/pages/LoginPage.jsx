import React, { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { Lock, Shield, User } from 'lucide-react'
import { useAuth } from '../context/AuthContext'

export default function LoginPage() {
  const { login } = useAuth()
  const navigate = useNavigate()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      await login(username, password)
      navigate('/')
    } catch (err) {
      setError(err.response?.data?.detail || 'Authentication failed. Check your credentials.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="min-h-screen bg-[#060B16] flex items-center justify-center px-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-[#11192C] p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-sky-500/15 border border-sky-500/30 text-sky-400">
            <Shield className="h-6 w-6" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">SentinelAI</h1>
            <p className="text-xs text-slate-400">Runtime Security for Autonomous AI Coding Agents</p>
          </div>
        </div>

        <h2 className="text-base font-semibold text-slate-200 mb-1">Security Console Sign In</h2>
        <p className="text-xs text-slate-400 mb-5">
          Authenticate to monitor AI agent sessions, policies, and runtime approvals.
        </p>

        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Username or Email</label>
            <div className="relative">
              <User className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="admin"
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] pl-9 pr-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                className="w-full rounded-lg border border-slate-700 bg-[#0A101F] pl-9 pr-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 py-2.5 text-sm font-semibold text-white transition-colors"
          >
            {loading ? 'Authenticating...' : 'Sign In to SentinelAI'}
          </button>
        </form>

        <div className="mt-5 rounded-lg border border-slate-800 bg-[#0A101F] p-3 text-xs text-slate-400">
          <span className="font-semibold text-sky-400">Local Demo Note:</span> Initial bootstrap admin credentials are documented in{' '}
          <code className="text-slate-300">.env.example</code> and <code className="text-slate-300">README.md</code>.
        </div>

        <p className="mt-5 text-center text-xs text-slate-400">
          Need an analyst account?{' '}
          <Link to="/register" className="text-sky-400 hover:text-sky-300 font-medium">
            Create an account
          </Link>
        </p>
      </div>
    </div>
  )
}

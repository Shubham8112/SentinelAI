import React, { useEffect, useState } from 'react'
import { Container, KeyRound, Settings, UserCheck } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { authApi, firewallApi } from '../services/api'

export default function SettingsPage() {
  const { user, refreshUser } = useAuth()
  const [profile, setProfile] = useState({
    full_name: user?.full_name || '',
    email: user?.email || '',
  })
  const [passwords, setPasswords] = useState({
    current_password: '',
    new_password: '',
  })
  const [sandbox, setSandbox] = useState(null)
  const [profileMsg, setProfileMsg] = useState('')
  const [pwdMsg, setPwdMsg] = useState('')
  const [pwdErr, setPwdErr] = useState('')

  useEffect(() => {
    firewallApi.sandboxStatus().then((r) => setSandbox(r.data)).catch(() => {})
  }, [])

  const saveProfile = async (e) => {
    e.preventDefault()
    setProfileMsg('')
    await authApi.updateProfile(profile)
    await refreshUser()
    setProfileMsg('Profile updated successfully.')
  }

  const changePassword = async (e) => {
    e.preventDefault()
    setPwdMsg('')
    setPwdErr('')
    try {
      await authApi.changePassword(passwords)
      setPasswords({ current_password: '', new_password: '' })
      setPwdMsg('Password changed successfully.')
    } catch (err) {
      setPwdErr(err.response?.data?.detail || 'Failed to update password.')
    }
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold text-slate-100">Platform Settings & Security Posture</h1>
        <p className="text-xs text-slate-400">
          Manage your operator profile, credentials, and inspect active sandbox isolation parameters.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <form onSubmit={saveProfile} className="rounded-xl border border-slate-800 bg-[#11192C] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <UserCheck className="h-4 w-4 text-sky-400" />
            Operator Profile ({user?.username})
          </h2>
          {profileMsg && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-300">
              {profileMsg}
            </div>
          )}
          <div>
            <label className="block text-xs text-slate-400 mb-1">Full Name</label>
            <input
              type="text"
              value={profile.full_name}
              onChange={(e) => setProfile({ ...profile, full_name: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">Email</label>
            <input
              type="email"
              required
              value={profile.email}
              onChange={(e) => setProfile({ ...profile, email: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
          >
            Save Profile
          </button>
        </form>

        <form onSubmit={changePassword} className="rounded-xl border border-slate-800 bg-[#11192C] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-sky-400" />
            Change Password
          </h2>
          {pwdMsg && (
            <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-300">
              {pwdMsg}
            </div>
          )}
          {pwdErr && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-300">
              {pwdErr}
            </div>
          )}
          <div>
            <label className="block text-xs text-slate-400 mb-1">Current Password</label>
            <input
              type="password"
              required
              value={passwords.current_password}
              onChange={(e) => setPasswords({ ...passwords, current_password: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-400 mb-1">New Password (min 8 chars)</label>
            <input
              type="password"
              required
              minLength={8}
              value={passwords.new_password}
              onChange={(e) => setPasswords({ ...passwords, new_password: e.target.value })}
              className="w-full rounded-lg border border-slate-700 bg-[#0A101F] px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-sky-600 hover:bg-sky-500 px-4 py-2 text-xs font-semibold text-white"
          >
            Update Password
          </button>
        </form>
      </div>

      {/* Sandbox Configuration Card */}
      <div className="rounded-xl border border-slate-800 bg-[#11192C] p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-200 flex items-center gap-2">
          <Container className="h-4 w-4 text-sky-400" />
          Execution Sandbox Security Controls
        </h2>
        <p className="text-xs text-slate-300">{sandbox?.message || 'Checking Docker daemon...'}</p>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 text-xs">
          {[
            ['Container User', '1000:1000 (non-root)'],
            ['Capabilities', 'cap_drop=ALL'],
            ['Root Filesystem', 'read_only=True'],
            ['Default Network', 'network_disabled=True'],
            ['Memory / PIDs', '256m / 64 PIDs'],
            ['Docker Socket', 'Never mounted'],
            ['Host Root', 'Never mounted'],
            ['Sandbox Image', sandbox?.image || 'sentinelai-sandbox:latest'],
          ].map(([k, v]) => (
            <div key={k} className="rounded-lg border border-slate-800 bg-[#0A101F] p-3">
              <div className="text-slate-500">{k}</div>
              <div className="mt-1 font-mono text-slate-200">{v}</div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

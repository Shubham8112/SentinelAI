import React from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { AuthProvider, useAuth } from './context/AuthContext'
import SocLayout from './layouts/SocLayout'
import LoginPage from './pages/LoginPage'
import RegisterPage from './pages/RegisterPage'
import DashboardPage from './pages/DashboardPage'
import LiveMonitoringPage from './pages/LiveMonitoringPage'
import ThreatDetectionPage from './pages/ThreatDetectionPage'
import AgentSessionsPage from './pages/AgentSessionsPage'
import ApprovalCenterPage from './pages/ApprovalCenterPage'
import SecurityPoliciesPage from './pages/SecurityPoliciesPage'
import FilesystemProtectionPage from './pages/FilesystemProtectionPage'
import NetworkMonitoringPage from './pages/NetworkMonitoringPage'
import AuditLogsPage from './pages/AuditLogsPage'
import AiRiskAnalysisPage from './pages/AiRiskAnalysisPage'
import SettingsPage from './pages/SettingsPage'
import { LoadingPanel } from './components/Badges'

function ProtectedRoute({ children }) {
  const { user, loading } = useAuth()
  if (loading) {
    return (
      <div className="min-h-screen bg-[#060B16] flex items-center justify-center">
        <LoadingPanel label="Verifying SentinelAI session..." />
      </div>
    )
  }
  if (!user) return <Navigate to="/login" replace />
  return children
}

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />

          <Route
            path="/"
            element={
              <ProtectedRoute>
                <SocLayout />
              </ProtectedRoute>
            }
          >
            <Route index element={<DashboardPage />} />
            <Route path="live-monitoring" element={<LiveMonitoringPage />} />
            <Route path="threat-detection" element={<ThreatDetectionPage />} />
            <Route path="sessions" element={<AgentSessionsPage />} />
            <Route path="approvals" element={<ApprovalCenterPage />} />
            <Route path="policies" element={<SecurityPoliciesPage />} />
            <Route path="filesystem" element={<FilesystemProtectionPage />} />
            <Route path="network" element={<NetworkMonitoringPage />} />
            <Route path="audit-logs" element={<AuditLogsPage />} />
            <Route path="ai-risk" element={<AiRiskAnalysisPage />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  )
}

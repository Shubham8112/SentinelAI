import axios from 'axios'

const api = axios.create({
  baseURL: `${import.meta.env.VITE_API_URL}/api`,
  timeout: 15000,
})

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('sentinelai_token')
  if (token) {
    config.headers.Authorization = `Bearer ${token}`
  }
  return config
})

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401) {
      localStorage.removeItem('sentinelai_token')
      if (window.location.pathname !== '/login' && window.location.pathname !== '/register') {
        window.location.href = '/login'
      }
    }
    return Promise.reject(error)
  }
)

export const authApi = {
  login: (data) => api.post('/auth/login', data),
  register: (data) => api.post('/auth/register', data),
  me: () => api.get('/auth/me'),
  updateProfile: (data) => api.put('/auth/profile', data),
  changePassword: (data) => api.post('/auth/change-password', data),
}

export const dashboardApi = {
  summary: () => api.get('/dashboard/summary'),
  activity: () => api.get('/dashboard/activity'),
  threatDistribution: () => api.get('/dashboard/threat-distribution'),
}

export const firewallApi = {
  evaluate: (data) => api.post('/firewall/evaluate', data),
  execute: (data) => api.post('/firewall/execute', data),
  events: (params) => api.get('/firewall/events', { params }),
  sandboxStatus: () => api.get('/firewall/sandbox-status'),
}

export const agentsApi = {
  listAgents: () => api.get('/agents'),
  listSessions: () => api.get('/agents/sessions'),
  createSession: (data) => api.post('/agents/sessions', data || {}),
  getSession: (id) => api.get(`/agents/sessions/${id}`),
  getSessionEvents: (id) => api.get(`/agents/sessions/${id}/events`),
  pauseSession: (id) => api.post(`/agents/sessions/${id}/pause`),
  resumeSession: (id) => api.post(`/agents/sessions/${id}/resume`),
  stopSession: (id) => api.post(`/agents/sessions/${id}/stop`),
  runDemo: (id) => api.post(`/agents/sessions/${id}/demo`),
}

export const approvalsApi = {
  list: (params) => api.get('/approvals', { params }),
  approve: (id, note = '') => api.post(`/approvals/${id}/approve`, { note }),
  reject: (id, note = '') => api.post(`/approvals/${id}/reject`, { note }),
  expire: (id) => api.post(`/approvals/${id}/expire`),
  executeApproved: (id) => api.post(`/approvals/${id}/execute`),
}

export const policiesApi = {
  list: () => api.get('/policies'),
  create: (data) => api.post('/policies', data),
  update: (id, data) => api.put(`/policies/${id}`, data),
  remove: (id) => api.delete(`/policies/${id}`),
}

export const monitoringApi = {
  filesystem: (params) => api.get('/monitoring/filesystem', { params }),
  workspaceFiles: () => api.get('/monitoring/workspace-files'),
  network: (params) => api.get('/monitoring/network', { params }),
}

export const auditApi = {
  list: (params) => api.get('/audit', { params }),
  verify: () => api.get('/audit/verify'),
  exportCsv: (params) => api.get('/audit/export', { params, responseType: 'blob' }),
}

export const aiApi = {
  status: () => api.get('/ai/status'),
  analyze: (data) => api.post('/ai/analyze', data),
  assessments: () => api.get('/ai/assessments'),
}

export default api

import React from 'react'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { DecisionBadge, RiskBadge, EmptyState } from './components/Badges'
import LoginPage from './pages/LoginPage'
import { AuthProvider } from './context/AuthContext'

describe('SentinelAI Frontend Components', () => {
  it('renders ALLOW, BLOCK, and REVIEW decision badges accurately', () => {
    render(
      <div>
        <DecisionBadge decision="ALLOW" />
        <DecisionBadge decision="BLOCK" />
        <DecisionBadge decision="REVIEW" />
      </div>
    )
    expect(screen.getByText('ALLOW')).toBeInTheDocument()
    expect(screen.getByText('BLOCK')).toBeInTheDocument()
    expect(screen.getByText('REVIEW')).toBeInTheDocument()
  })

  it('renders RiskBadge with score and severity level', () => {
    render(<RiskBadge score={92} level="critical" />)
    expect(screen.getByText('92')).toBeInTheDocument()
    expect(screen.getByText('critical')).toBeInTheDocument()
  })

  it('renders EmptyState message when no telemetry exists', () => {
    render(<EmptyState title="No Events" description="Waiting for agent actions" />)
    expect(screen.getByText('No Events')).toBeInTheDocument()
    expect(screen.getByText('Waiting for agent actions')).toBeInTheDocument()
  })

  it('renders SentinelAI Login Page with sign-in form', () => {
    render(
      <AuthProvider>
        <MemoryRouter>
          <LoginPage />
        </MemoryRouter>
      </AuthProvider>
    )
    expect(screen.getByText('SentinelAI')).toBeInTheDocument()
    expect(screen.getByText('Sign In to SentinelAI')).toBeInTheDocument()
  })
})

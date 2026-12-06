import { useEffect, useRef, useState } from 'react'

export function useWebSocketEvents(enabled = true) {
  const [connected, setConnected] = useState(false)
  const [liveEvents, setLiveEvents] = useState([])
  const [lastEvent, setLastEvent] = useState(null)
  const wsRef = useRef(null)

  useEffect(() => {
    if (!enabled) return
    const token = localStorage.getItem('sentinelai_token')
    if (!token) return

    const apiBaseUrl = import.meta.env.VITE_API_URL
    const wsBaseUrl = apiBaseUrl.replace(/^http/, 'ws').replace(/\/+$/, '')
    const wsUrl = `${wsBaseUrl}/ws/security-events?token=${encodeURIComponent(token)}`

    let active = true
    let pingTimer = null

    const connect = () => {
      if (!active) return
      const ws = new WebSocket(wsUrl)
      wsRef.current = ws

      ws.onopen = () => {
        if (!active) return
        setConnected(true)
        pingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send('ping')
          }
        }, 25000)
      }

      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data)
          if (parsed.type === 'pong') return
          setLastEvent(parsed)
          if (parsed.type === 'security_event' && parsed.data) {
            setLiveEvents((prev) => [parsed.data, ...prev].slice(0, 50))
          }
        } catch {
          // ignore malformed messages
        }
      }

      ws.onclose = () => {
        if (!active) return
        setConnected(false)
        if (pingTimer) clearInterval(pingTimer)
      }

      ws.onerror = () => {
        ws.close()
      }
    }

    connect()

    return () => {
      active = false
      if (pingTimer) clearInterval(pingTimer)
      if (wsRef.current) {
        wsRef.current.close()
      }
    }
  }, [enabled])

  return { connected, liveEvents, lastEvent }
}

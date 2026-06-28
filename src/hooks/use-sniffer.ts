'use client'

import { useEffect, useRef, useState, useCallback } from 'react'
import { io, Socket } from 'socket.io-client'
import { toast } from 'sonner'
import type { Alert, Binding, Packet, Scenario, Stats } from '@/lib/sniffer-types'

const MAX_PACKETS_CLIENT = 200
const MAX_ALERTS_CLIENT = 100
const MAX_TIMELINE_POINTS = 60  // keep last 60 samples (~1 minute at 1s sampling)

export interface TimelinePoint {
  ts: number            // epoch ms (bucket start)
  packets: number       // packets seen in this bucket
  alerts: number        // alerts raised in this bucket
  critical: number      // critical alerts in this bucket
}

interface SnifferState {
  connected: boolean
  running: boolean
  scenario: Scenario
  macIpThreshold: number
  packets: Packet[]
  alerts: Alert[]
  bindings: Binding[]
  stats: Stats
  timeline: TimelinePoint[]
}

const initialStats: Stats = {
  packetsCaptured: 0,
  bytesCaptured: 0,
  alertsCount: 0,
  criticalCount: 0,
  warnCount: 0,
  bindingsCount: 0,
  durationSec: 0,
  protoCounts: { arp: 0, tcp: 0, udp: 0, icmp: 0, dns: 0, dhcp: 0, other: 0 },
}

export function useSniffer() {
  const socketRef = useRef<Socket | null>(null)
  // Track packet & alert counts per second bucket for the timeline chart.
  // We use refs so the 1-second interval doesn't depend on state updates.
  const packetCounterRef = useRef(0)
  const alertCounterRef = useRef(0)
  const criticalCounterRef = useRef(0)
  // Track the last seen packet/alert id so we can compute per-bucket deltas.
  const lastPacketIdRef = useRef(0)
  const lastAlertIdRef = useRef(0)
  // Rate-limit toast notifications: one per kind per 3 seconds.
  const lastToastRef = useRef<Record<string, number>>({})

  const [state, setState] = useState<SnifferState>({
    connected: false,
    running: false,
    scenario: 'arp-attack',
    macIpThreshold: 3,
    packets: [],
    alerts: [],
    bindings: [],
    stats: initialStats,
    timeline: [],
  })

  // Reset counters when a fresh state arrives (hello / reset events).
  const resetCounters = useCallback(() => {
    packetCounterRef.current = 0
    alertCounterRef.current = 0
    criticalCounterRef.current = 0
  }, [])

  useEffect(() => {
    const socketUrl = typeof window !== 'undefined' && window.location.hostname === 'localhost'
      ? 'http://localhost:3003'
      : '/?XTransformPort=3003'
    const socket = io(socketUrl, {
      transports: ['websocket', 'polling'],
      forceNew: true,
      reconnection: true,
      reconnectionAttempts: 10,
      reconnectionDelay: 1000,
      timeout: 10000,
    })
    socketRef.current = socket

    socket.on('connect', () => {
      setState(s => ({ ...s, connected: true }))
    })
    socket.on('disconnect', () => {
      setState(s => ({ ...s, connected: false, running: false }))
    })

    socket.on('hello', (payload: {
      stats: Stats; bindings: Binding[]; packets: Packet[]; alerts: Alert[];
      running: boolean; scenario: Scenario; macIpThreshold: number
    }) => {
      lastPacketIdRef.current = payload.packets[0]?.id ?? 0
      lastAlertIdRef.current = payload.alerts[0]?.id ?? 0
      setState(s => ({
        ...s,
        stats: payload.stats,
        bindings: payload.bindings,
        packets: payload.packets.slice(0, MAX_PACKETS_CLIENT),
        alerts: payload.alerts.slice(0, MAX_ALERTS_CLIENT),
        running: payload.running,
        scenario: payload.scenario,
        macIpThreshold: payload.macIpThreshold,
        timeline: [],  // fresh timeline on hello
      }))
    })

    socket.on('packet', (pkt: Packet) => {
      packetCounterRef.current++
      lastPacketIdRef.current = pkt.id
      setState(s => ({
        ...s,
        packets: [pkt, ...s.packets].slice(0, MAX_PACKETS_CLIENT),
      }))
    })

    socket.on('alert', (alert: Alert) => {
      alertCounterRef.current++
      if (alert.severity === 'CRITICAL') criticalCounterRef.current++
      lastAlertIdRef.current = alert.id
      setState(s => ({
        ...s,
        alerts: [alert, ...s.alerts].slice(0, MAX_ALERTS_CLIENT),
      }))
      // Fire a toast notification for CRITICAL alerts (rate-limited to 1 per 3s per kind)
      if (alert.severity === 'CRITICAL') {
        const dedupKey = `crit-${alert.kind}`
        const now = Date.now()
        const last = lastToastRef.current[dedupKey] ?? 0
        if (now - last > 3000) {
          lastToastRef.current[dedupKey] = now
          toast.error(`[${alert.kind}] ${alert.message.slice(0, 120)}${alert.message.length > 120 ? '…' : ''}`, {
            description: alert.ip ? `IP: ${alert.ip}` : undefined,
            duration: 6000,
          })
        }
      }
    })

    socket.on('bindings', (bindings: Binding[]) => {
      setState(s => ({ ...s, bindings }))
    })

    socket.on('stats', (stats: Stats) => {
      setState(s => ({ ...s, stats }))
    })

    socket.on('session-started', (p: { scenario: Scenario; macIpThreshold: number }) => {
      resetCounters()
      setState(s => ({ ...s, running: true, scenario: p.scenario, macIpThreshold: p.macIpThreshold, timeline: [] }))
    })
    socket.on('session-stopped', (stats: Stats) => {
      setState(s => ({ ...s, running: false, stats }))
    })
    socket.on('session-reset', (p: { packets: Packet[]; alerts: Alert[]; bindings: Binding[]; stats: Stats }) => {
      resetCounters()
      setState(s => ({
        ...s,
        packets: p.packets,
        alerts: p.alerts,
        bindings: p.bindings,
        stats: p.stats,
        running: false,
        timeline: [],
      }))
    })
    socket.on('scenario-changed', (sc: Scenario) => {
      setState(s => ({ ...s, scenario: sc }))
    })
    socket.on('threshold-changed', (n: number) => {
      setState(s => ({ ...s, macIpThreshold: n }))
    })
    socket.on('alerts-cleared', () => {
      setState(s => ({ ...s, alerts: [] }))
    })

    // Sample timeline once per second while running.
    const interval = setInterval(() => {
      setState((s) => {
        if (!s.running) return s
        const now = Date.now()
        const bucket: TimelinePoint = {
          ts: now,
          packets: packetCounterRef.current,
          alerts: alertCounterRef.current,
          critical: criticalCounterRef.current,
        }
        // Reset bucket counters
        packetCounterRef.current = 0
        alertCounterRef.current = 0
        criticalCounterRef.current = 0
        const next = [...s.timeline, bucket]
        if (next.length > MAX_TIMELINE_POINTS) next.shift()
        return { ...s, timeline: next }
      })
    }, 1000)

    return () => {
      socket.disconnect()
      socketRef.current = null
      clearInterval(interval)
    }
  }, [resetCounters])

  const start = useCallback(() => socketRef.current?.emit('start'), [])
  const stop = useCallback(() => socketRef.current?.emit('stop'), [])
  const reset = useCallback(() => socketRef.current?.emit('reset'), [])
  const clearAlerts = useCallback(() => socketRef.current?.emit('clear-alerts'), [])
  const setScenario = useCallback((sc: Scenario) => socketRef.current?.emit('set-scenario', sc), [])
  const setThreshold = useCallback((n: number) => socketRef.current?.emit('set-threshold', n), [])

  return {
    ...state,
    start, stop, reset, clearAlerts, setScenario, setThreshold,
  }
}

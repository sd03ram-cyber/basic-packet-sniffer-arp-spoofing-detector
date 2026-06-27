'use client'

import { useEffect, useRef, useState, useCallback } from 'react'
import { io, Socket } from 'socket.io-client'
import type { Alert, Binding, Packet, Scenario, Stats } from '@/lib/sniffer-types'

const MAX_PACKETS_CLIENT = 200
const MAX_ALERTS_CLIENT = 100

interface SnifferState {
  connected: boolean
  running: boolean
  scenario: Scenario
  macIpThreshold: number
  packets: Packet[]
  alerts: Alert[]
  bindings: Binding[]
  stats: Stats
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
  const [state, setState] = useState<SnifferState>({
    connected: false,
    running: false,
    scenario: 'arp-attack',
    macIpThreshold: 3,
    packets: [],
    alerts: [],
    bindings: [],
    stats: initialStats,
  })

  useEffect(() => {
    const socket = io('/?XTransformPort=3003', {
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
      setState(s => ({
        ...s,
        stats: payload.stats,
        bindings: payload.bindings,
        packets: payload.packets.slice(0, MAX_PACKETS_CLIENT),
        alerts: payload.alerts.slice(0, MAX_ALERTS_CLIENT),
        running: payload.running,
        scenario: payload.scenario,
        macIpThreshold: payload.macIpThreshold,
      }))
    })

    socket.on('packet', (pkt: Packet) => {
      setState(s => ({
        ...s,
        packets: [pkt, ...s.packets].slice(0, MAX_PACKETS_CLIENT),
      }))
    })

    socket.on('alert', (alert: Alert) => {
      setState(s => ({
        ...s,
        alerts: [alert, ...s.alerts].slice(0, MAX_ALERTS_CLIENT),
      }))
    })

    socket.on('bindings', (bindings: Binding[]) => {
      setState(s => ({ ...s, bindings }))
    })

    socket.on('stats', (stats: Stats) => {
      setState(s => ({ ...s, stats }))
    })

    socket.on('session-started', (p: { scenario: Scenario; macIpThreshold: number }) => {
      setState(s => ({ ...s, running: true, scenario: p.scenario, macIpThreshold: p.macIpThreshold }))
    })
    socket.on('session-stopped', (stats: Stats) => {
      setState(s => ({ ...s, running: false, stats }))
    })
    socket.on('session-reset', (p: { packets: Packet[]; alerts: Alert[]; bindings: Binding[]; stats: Stats }) => {
      setState(s => ({
        ...s,
        packets: p.packets,
        alerts: p.alerts,
        bindings: p.bindings,
        stats: p.stats,
        running: false,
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

    return () => {
      socket.disconnect()
      socketRef.current = null
    }
  }, [])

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

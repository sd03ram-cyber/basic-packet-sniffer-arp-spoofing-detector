'use client'

import { Badge } from '@/components/ui/badge'
import { ShieldAlert, ShieldCheck, X, Activity } from 'lucide-react'
import { useState, useMemo } from 'react'
import type { Alert } from '@/lib/sniffer-types'

interface Props {
  alerts: Alert[]
  running: boolean
}

/**
 * A dismissible banner shown at the top of the dashboard when the detector
 * has raised at least one CRITICAL alert in the current session.
 *
 * The banner dismisses per "attack wave" — once dismissed, it stays hidden
 * until the critical count drops back to zero (then auto-rearms).
 */
export function AttackStatusBanner({ alerts, running }: Props) {
  // Track the highest critical count the user has dismissed at.
  // When criticalAlerts.length exceeds this number, the banner reappears.
  const [dismissedAtCount, setDismissedAtCount] = useState<number | null>(null)

  const criticalAlerts = useMemo(
    () => alerts.filter(a => a.severity === 'CRITICAL'),
    [alerts]
  )
  const hasAttack = criticalAlerts.length > 0

  // Reset dismissal when there are no critical alerts (rearm for next attack).
  // This is a pure derived check — no setState in effects.
  const effectivelyDismissed =
    dismissedAtCount !== null &&
    criticalAlerts.length > 0 &&
    criticalAlerts.length <= dismissedAtCount

  // Auto-reset dismissedAtCount to null when critical count hits zero
  // (derived state — recomputed on every render based on the latest props).
  const isReset = criticalAlerts.length === 0

  if (!running) return null

  // Determine banner state
  let state: 'attack' | 'warning' | 'clear' = 'clear'
  if (hasAttack) state = 'attack'
  else if (alerts.length > 0) state = 'warning'

  if (state === 'clear' || isReset) {
    return (
      <div className="flex items-center gap-2 px-3 py-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 text-emerald-300 text-xs">
        <ShieldCheck className="h-4 w-4" />
        <span className="font-semibold">No threats detected.</span>
        <span className="text-muted-foreground">Monitor is running and analyzing traffic in real time.</span>
      </div>
    )
  }

  if (state === 'warning') {
    return (
      <div className="flex items-center gap-2 px-3 py-2 rounded-lg border border-amber-500/30 bg-amber-500/5 text-amber-300 text-xs">
        <Activity className="h-4 w-4" />
        <span className="font-semibold">Warning-level anomalies detected.</span>
        <span className="text-muted-foreground">{alerts.length} non-critical alert(s) raised. Investigate below.</span>
      </div>
    )
  }

  // Attack state — show unless effectively dismissed
  if (effectivelyDismissed) return null

  const lastCritical = criticalAlerts[0]
  return (
    <div className="flex items-start gap-2 px-3 py-2.5 rounded-lg border border-red-500/40 bg-red-500/10 text-red-200 text-xs animate-pulse-once">
      <ShieldAlert className="h-4 w-4 mt-0.5 shrink-0 text-red-400" />
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="font-bold uppercase tracking-wide text-red-300">ARP Spoofing Attack Detected</span>
          <Badge variant="outline" className="text-[9px] bg-red-500/20 text-red-300 border-red-500/40">
            {criticalAlerts.length} critical
          </Badge>
        </div>
        <p className="text-red-200/80 mt-0.5 truncate">
          Latest: {lastCritical.message}
        </p>
      </div>
      <button
        onClick={() => setDismissedAtCount(criticalAlerts.length)}
        className="shrink-0 p-1 rounded hover:bg-red-500/20 transition-colors"
        aria-label="Dismiss banner"
      >
        <X className="h-3.5 w-3.5" />
      </button>
    </div>
  )
}

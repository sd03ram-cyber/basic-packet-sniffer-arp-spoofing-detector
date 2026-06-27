'use client'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import {
  ScrollText, ShieldAlert, AlertTriangle, Info, Lightbulb, ChevronDown, ChevronRight,
} from 'lucide-react'
import { useState } from 'react'
import {
  ALERT_SEVERITY_STYLES, REMEDIATION_TIPS, ALERT_KIND_DESCRIPTIONS,
  type Alert,
} from '@/lib/sniffer-types'

interface Props {
  alerts: Alert[]
}

function fmtTime(ts: number): string {
  const d = new Date(ts)
  return d.toLocaleTimeString('en-US', { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0')
}

function kindLabel(kind: string): string {
  return kind
    .split('_')
    .map((w) => w.charAt(0) + w.slice(1).toLowerCase())
    .join(' ')
}

function severityIcon(sev: Alert['severity']) {
  if (sev === 'CRITICAL') return <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
  if (sev === 'WARN')     return <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
  return <Info className="h-3.5 w-3.5 text-sky-400" />
}

interface AlertCardProps {
  alert: Alert
}

function AlertCard({ alert }: AlertCardProps) {
  const [expanded, setExpanded] = useState(false)
  const style = ALERT_SEVERITY_STYLES[alert.severity]
  const tip = REMEDIATION_TIPS[alert.kind]
  const description = ALERT_KIND_DESCRIPTIONS[alert.kind]
  const hasDetails = Boolean(tip || description)

  return (
    <div className={`rounded-md border p-2.5 ${style.bg} ${style.fg}`}>
      <div className="flex items-center gap-2 mb-1">
        {severityIcon(alert.severity)}
        <Badge variant="outline" className={`text-[9px] font-bold py-0 h-4 ${style.badge}`}>
          {alert.severity}
        </Badge>
        <span className="text-[10px] font-semibold uppercase tracking-wide opacity-80">
          {kindLabel(alert.kind)}
        </span>
        <span className="ml-auto text-[10px] text-muted-foreground tabular-nums">
          {fmtTime(alert.ts)}
        </span>
      </div>
      <p className="text-xs leading-relaxed font-mono">
        {alert.message}
      </p>
      {(alert.oldMac || alert.newMac) && (
        <div className="mt-1.5 text-[10px] font-mono opacity-75 flex flex-wrap gap-x-3 gap-y-0.5">
          {alert.oldMac && (
            <span className="line-through opacity-60">old: {alert.oldMac.toUpperCase()}</span>
          )}
          {alert.newMac && (
            <span className="font-semibold">new: {alert.newMac.toUpperCase()}</span>
          )}
          {alert.ip && <span>ip: {alert.ip}</span>}
        </div>
      )}

      {hasDetails && (
        <button
          onClick={() => setExpanded(!expanded)}
          className="mt-1.5 flex items-center gap-1 text-[10px] text-muted-foreground hover:text-foreground transition-colors"
        >
          {expanded ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
          {expanded ? 'Hide details' : 'Show details & remediation'}
        </button>
      )}

      {expanded && hasDetails && (
        <div className="mt-2 space-y-2 text-[11px]">
          {description && (
            <div className="rounded bg-background/40 border border-border/40 p-2">
              <div className="flex items-center gap-1 text-[10px] uppercase tracking-wide text-muted-foreground mb-0.5">
                <Info className="h-3 w-3" /> What this means
              </div>
              <p className="text-muted-foreground leading-relaxed">{description}</p>
            </div>
          )}
          {tip && (
            <div className="rounded bg-amber-500/5 border border-amber-500/30 p-2">
              <div className="flex items-center gap-1 text-[10px] uppercase tracking-wide text-amber-300 mb-0.5">
                <Lightbulb className="h-3 w-3" /> Remediation
              </div>
              <p className="text-amber-100/90 leading-relaxed">{tip}</p>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export function AlertsPanel({ alerts }: Props) {
  return (
    <Card className="flex flex-col h-full bg-card/60 backdrop-blur">
      <CardHeader className="py-3 flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2">
          <ScrollText className="h-4 w-4 text-red-400" />
          Security Alerts
        </CardTitle>
        <div className="flex gap-1.5">
          <Badge variant="outline" className="text-[10px] bg-red-500/10 text-red-300 border-red-500/30">
            {alerts.filter(a => a.severity === 'CRITICAL').length} CRIT
          </Badge>
          <Badge variant="outline" className="text-[10px] bg-amber-500/10 text-amber-300 border-amber-500/30">
            {alerts.filter(a => a.severity === 'WARN').length} WARN
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="flex-1 p-0">
        <ScrollArea className="h-[400px] md:h-[540px]">
          {alerts.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-full text-muted-foreground text-sm py-16">
              <ShieldAlert className="h-8 w-8 mb-2 opacity-40" />
              <p>No alerts.</p>
              <p className="text-xs mt-1">The detector is monitoring for ARP spoofing signatures.</p>
            </div>
          ) : (
            <div className="p-2 space-y-2">
              {alerts.map((alert) => (
                <AlertCard key={alert.id} alert={alert} />
              ))}
            </div>
          )}
        </ScrollArea>
      </CardContent>
    </Card>
  )
}

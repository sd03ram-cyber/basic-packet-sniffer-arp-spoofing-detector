'use client'

import { Button } from '@/components/ui/button'
import { toast } from 'sonner'
import { Download, FileJson, FileSpreadsheet } from 'lucide-react'
import type { Alert, Binding, Stats } from '@/lib/sniffer-types'

interface Props {
  alerts: Alert[]
  bindings: Binding[]
  stats: Stats
  disabled?: boolean
}

function downloadBlob(content: string, filename: string, mime: string) {
  const blob = new Blob([content], { type: mime })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}

function ts(ts: number): string {
  return new Date(ts).toISOString()
}

function exportJSON(alerts: Alert[], bindings: Binding[], stats: Stats) {
  const payload = {
    exported_at: new Date().toISOString(),
    summary: {
      packets_captured: stats.packetsCaptured,
      bytes_captured: stats.bytesCaptured,
      alerts_count: stats.alertsCount,
      critical_count: stats.criticalCount,
      warn_count: stats.warnCount,
      bindings_count: stats.bindingsCount,
      duration_sec: stats.durationSec,
      proto_counts: stats.protoCounts,
    },
    alerts: alerts.map(a => ({
      id: a.id,
      timestamp: ts(a.ts),
      severity: a.severity,
      kind: a.kind,
      message: a.message,
      ip: a.ip ?? null,
      old_mac: a.oldMac ?? null,
      new_mac: a.newMac ?? null,
    })),
    bindings: bindings.map(b => ({
      ip: b.ip,
      mac: b.mac,
      vendor: b.vendor,
      first_seen: ts(b.firstSeen),
      last_seen: ts(b.lastSeen),
      count: b.count,
    })),
  }
  const filename = `arp-guard-export-${Date.now()}.json`
  downloadBlob(JSON.stringify(payload, null, 2), filename, 'application/json')
  toast.success(`Exported ${alerts.length} alerts + ${bindings.length} bindings to ${filename}`)
}

function exportCSV(alerts: Alert[], bindings: Binding[]) {
  // Comma-separated, with two sections. Quotes any field containing commas.
  const q = (s: string | number | undefined | null) => {
    if (s === undefined || s === null) return ''
    const str = String(s)
    return str.includes(',') || str.includes('"') ? `"${str.replace(/"/g, '""')}"` : str
  }
  const lines: string[] = []
  lines.push('# Alerts')
  lines.push(['id', 'timestamp', 'severity', 'kind', 'ip', 'old_mac', 'new_mac', 'message'].map(q).join(','))
  for (const a of alerts) {
    lines.push([a.id, ts(a.ts), a.severity, a.kind, a.ip ?? '', a.oldMac ?? '', a.newMac ?? '', a.message].map(q).join(','))
  }
  lines.push('')
  lines.push('# Bindings')
  lines.push(['ip', 'mac', 'vendor', 'first_seen', 'last_seen', 'count'].map(q).join(','))
  for (const b of bindings) {
    lines.push([b.ip, b.mac, b.vendor, ts(b.firstSeen), ts(b.lastSeen), b.count].map(q).join(','))
  }
  const filename = `arp-guard-export-${Date.now()}.csv`
  downloadBlob(lines.join('\n'), filename, 'text/csv')
  toast.success(`Exported ${alerts.length} alerts + ${bindings.length} bindings to ${filename}`)
}

export function ExportButtons({ alerts, bindings, stats, disabled }: Props) {
  const hasData = alerts.length > 0 || bindings.length > 0

  return (
    <div className="flex items-center gap-1.5">
      <Button
        variant="outline"
        size="sm"
        onClick={() => exportJSON(alerts, bindings, stats)}
        disabled={disabled || !hasData}
        title="Export alerts + bindings + stats as JSON"
        className="h-7 text-xs"
      >
        <FileJson className="h-3.5 w-3.5 mr-1" />
        JSON
      </Button>
      <Button
        variant="outline"
        size="sm"
        onClick={() => exportCSV(alerts, bindings)}
        disabled={disabled || !hasData}
        title="Export alerts + bindings as CSV"
        className="h-7 text-xs"
      >
        <FileSpreadsheet className="h-3.5 w-3.5 mr-1" />
        CSV
      </Button>
    </div>
  )
}

'use client'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Activity, AlertTriangle, Network, Database, Zap, ShieldAlert } from 'lucide-react'
import type { Stats } from '@/lib/sniffer-types'

interface Props {
  stats: Stats
  running: boolean
}

function humanSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KB`
  if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(2)} MB`
  return `${(bytes / 1024 ** 3).toFixed(2)} GB`
}

function fmtDuration(sec: number): string {
  if (sec < 60) return `${sec.toFixed(1)}s`
  const m = Math.floor(sec / 60)
  const s = Math.floor(sec % 60)
  return `${m}m ${s}s`
}

export function StatsCards({ stats, running }: Props) {
  const pps = stats.durationSec > 0 ? (stats.packetsCaptured / stats.durationSec).toFixed(1) : '0.0'

  return (
    <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3">
      <Card className="bg-card/60 backdrop-blur">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Packets</span>
            <Activity className="h-3.5 w-3.5" />
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-0">
          <div className="text-2xl font-bold tabular-nums">{stats.packetsCaptured.toLocaleString()}</div>
          <p className="text-[10px] text-muted-foreground mt-0.5">{pps} pkt/s</p>
        </CardContent>
      </Card>

      <Card className="bg-card/60 backdrop-blur">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Bytes</span>
            <Database className="h-3.5 w-3.5" />
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-0">
          <div className="text-2xl font-bold tabular-nums">{humanSize(stats.bytesCaptured)}</div>
          <p className="text-[10px] text-muted-foreground mt-0.5">captured</p>
        </CardContent>
      </Card>

      <Card className="bg-card/60 backdrop-blur">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Bindings</span>
            <Network className="h-3.5 w-3.5" />
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-0">
          <div className="text-2xl font-bold tabular-nums">{stats.bindingsCount}</div>
          <p className="text-[10px] text-muted-foreground mt-0.5">IP→MAC tracked</p>
        </CardContent>
      </Card>

      <Card className="bg-card/60 backdrop-blur border-red-500/30">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Critical</span>
            <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-0">
          <div className="text-2xl font-bold tabular-nums text-red-400">{stats.criticalCount}</div>
          <p className="text-[10px] text-muted-foreground mt-0.5">alerts</p>
        </CardContent>
      </Card>

      <Card className="bg-card/60 backdrop-blur border-amber-500/30">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Warnings</span>
            <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-0">
          <div className="text-2xl font-bold tabular-nums text-amber-400">{stats.warnCount}</div>
          <p className="text-[10px] text-muted-foreground mt-0.5">alerts</p>
        </CardContent>
      </Card>

      <Card className="bg-card/60 backdrop-blur">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center justify-between text-xs font-medium text-muted-foreground">
            <span>Duration</span>
            <Zap className="h-3.5 w-3.5" />
          </CardTitle>
        </CardHeader>
        <CardContent className="pt-0">
          <div className="text-2xl font-bold tabular-nums">{fmtDuration(stats.durationSec)}</div>
          <p className="text-[10px] mt-0.5">
            {running ? (
              <Badge variant="outline" className="text-[9px] py-0 px-1 h-3.5 bg-emerald-500/10 text-emerald-300 border-emerald-500/30">
                ● LIVE
              </Badge>
            ) : (
              <span className="text-muted-foreground">idle</span>
            )}
          </p>
        </CardContent>
      </Card>
    </div>
  )
}

'use client'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
} from 'recharts'
import { Activity, AlertCircle } from 'lucide-react'
import type { TimelinePoint } from '@/hooks/use-sniffer'

interface Props {
  timeline: TimelinePoint[]
  running: boolean
}

function fmtTime(ts: number): string {
  const d = new Date(ts)
  return d.toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

const tooltipStyle = {
  backgroundColor: 'hsl(var(--card))',
  border: '1px solid hsl(var(--border))',
  borderRadius: '6px',
  fontSize: '12px',
}

export function TrafficTimeline({ timeline, running }: Props) {
  const totalPackets = timeline.reduce((sum, p) => sum + p.packets, 0)
  const totalAlerts = timeline.reduce((sum, p) => sum + p.alerts, 0)
  const peakPackets = timeline.reduce((max, p) => Math.max(max, p.packets), 0)

  return (
    <Card className="flex flex-col h-full bg-card/60 backdrop-blur">
      <CardHeader className="py-3 flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2">
          <Activity className={`h-4 w-4 ${running ? 'text-emerald-400' : 'text-muted-foreground'}`} />
          Traffic Timeline
          <span className="text-[10px] text-muted-foreground font-normal ml-1">
            (last {timeline.length}s)
          </span>
        </CardTitle>
        <div className="flex gap-1.5">
          <Badge variant="outline" className="text-[10px] bg-emerald-500/10 text-emerald-300 border-emerald-500/30">
            {totalPackets} pkts
          </Badge>
          <Badge variant="outline" className="text-[10px] bg-red-500/10 text-red-300 border-red-500/30">
            {totalAlerts} alerts
          </Badge>
        </div>
      </CardHeader>
      <CardContent className="flex-1 p-2">
        {timeline.length === 0 ? (
          <div className="flex flex-col items-center justify-center h-[260px] text-muted-foreground text-sm">
            <Activity className="h-8 w-8 mb-2 opacity-40" />
            <p>No timeline data yet.</p>
            <p className="text-xs mt-1">Start a capture to see traffic & alerts per second.</p>
          </div>
        ) : (
          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline} margin={{ top: 10, right: 12, left: -10, bottom: 0 }}>
                <defs>
                  <linearGradient id="pktGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.5} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="alertGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#ef4444" stopOpacity={0.6} />
                    <stop offset="95%" stopColor="#ef4444" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="hsl(var(--border))" strokeOpacity={0.3} />
                <XAxis
                  dataKey="ts"
                  tickFormatter={fmtTime}
                  stroke="hsl(var(--muted-foreground))"
                  fontSize={10}
                  tickLine={false}
                  axisLine={false}
                  interval="preserveStartEnd"
                  minTickGap={40}
                />
                <YAxis
                  stroke="hsl(var(--muted-foreground))"
                  fontSize={10}
                  tickLine={false}
                  axisLine={false}
                  allowDecimals={false}
                  width={32}
                />
                <Tooltip
                  contentStyle={tooltipStyle}
                  labelStyle={{ color: 'hsl(var(--foreground))' }}
                  labelFormatter={(label) => fmtTime(Number(label))}
                  formatter={(value: number, name: string) => [
                    value,
                    name === 'packets' ? 'Packets/s' : name === 'alerts' ? 'Alerts/s' : 'Critical/s',
                  ]}
                />
                <Legend
                  verticalAlign="top"
                  height={20}
                  iconType="line"
                  wrapperStyle={{ fontSize: '10px' }}
                />
                <Area
                  type="monotone"
                  dataKey="packets"
                  name="packets"
                  stroke="#10b981"
                  strokeWidth={2}
                  fill="url(#pktGrad)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="alerts"
                  name="alerts"
                  stroke="#ef4444"
                  strokeWidth={2}
                  fill="url(#alertGrad)"
                  isAnimationActive={false}
                />
                <Area
                  type="monotone"
                  dataKey="critical"
                  name="critical"
                  stroke="#f59e0b"
                  strokeWidth={1.5}
                  strokeDasharray="4 2"
                  fill="none"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </CardContent>
      {timeline.length > 0 && (
        <div className="px-3 pb-2 flex items-center justify-between text-[10px] text-muted-foreground">
          <span className="flex items-center gap-1">
            <AlertCircle className="h-3 w-3" />
            Peak: {peakPackets} pkt/s
          </span>
          <span>Sampled every 1s</span>
        </div>
      )}
    </Card>
  )
}

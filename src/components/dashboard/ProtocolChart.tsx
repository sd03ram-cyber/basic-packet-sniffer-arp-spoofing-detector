'use client'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { PieChart, Pie, Cell, ResponsiveContainer, Tooltip, Legend } from 'recharts'
import { PieChart as PieIcon } from 'lucide-react'
import { PROTO_COLORS, type Proto, type Stats } from '@/lib/sniffer-types'

interface Props {
  stats: Stats
}

const PROTO_ORDER: Proto[] = ['arp', 'tcp', 'udp', 'icmp', 'dns', 'dhcp', 'other']

// Hex colors matching the PROTO_COLORS palette for recharts
const PROTO_HEX: Record<Proto, string> = {
  arp:   '#d946ef',  // fuchsia-500
  tcp:   '#10b981',  // emerald-500
  udp:   '#f59e0b',  // amber-500
  icmp:  '#0ea5e9',  // sky-500
  dns:   '#8b5cf6',  // violet-500
  dhcp:  '#f43f5e',  // rose-500
  other: '#71717a',  // zinc-500
}

export function ProtocolChart({ stats }: Props) {
  const data = PROTO_ORDER
    .map((p) => ({ name: PROTO_COLORS[p].label, proto: p, value: stats.protoCounts[p] || 0 }))
    .filter((d) => d.value > 0)

  const total = data.reduce((sum, d) => sum + d.value, 0)

  return (
    <Card className="flex flex-col h-full bg-card/60 backdrop-blur">
      <CardHeader className="py-3 flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2">
          <PieIcon className="h-4 w-4 text-violet-400" />
          Protocol Distribution
        </CardTitle>
        <span className="text-[10px] text-muted-foreground tabular-nums">
          {total} total
        </span>
      </CardHeader>
      <CardContent className="flex-1 p-2">
        {total === 0 ? (
          <div className="flex flex-col items-center justify-center h-[260px] text-muted-foreground text-sm">
            <PieIcon className="h-8 w-8 mb-2 opacity-40" />
            <p>No traffic captured yet.</p>
          </div>
        ) : (
          <div className="h-[260px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data}
                  cx="50%"
                  cy="50%"
                  innerRadius={50}
                  outerRadius={85}
                  paddingAngle={2}
                  dataKey="value"
                  nameKey="name"
                  stroke="hsl(var(--background))"
                  strokeWidth={2}
                >
                  {data.map((entry) => (
                    <Cell key={entry.proto} fill={PROTO_HEX[entry.proto]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: 'hsl(var(--card))',
                    border: '1px solid hsl(var(--border))',
                    borderRadius: '6px',
                    fontSize: '12px',
                  }}
                  labelStyle={{ color: 'hsl(var(--foreground))' }}
                  formatter={(value: number, _name: string, entry: any) => {
                    const pct = total > 0 ? ((value / total) * 100).toFixed(1) : '0'
                    return [`${value} packets (${pct}%)`, entry.payload.name]
                  }}
                />
                <Legend
                  verticalAlign="bottom"
                  height={28}
                  iconType="circle"
                  wrapperStyle={{ fontSize: '11px' }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </CardContent>
    </Card>
  )
}

'use client'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Radio } from 'lucide-react'
import { PROTO_COLORS, type Packet } from '@/lib/sniffer-types'

interface Props {
  packets: Packet[]
  running: boolean
}

function fmtTime(ts: number): string {
  const d = new Date(ts)
  return d.toLocaleTimeString('en-US', { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0')
}

function fmtPacketLine(pkt: Packet): string {
  // Build a short text summary that mirrors the CLI one-liner.
  if (pkt.isArp) {
    const op = pkt.arpOp === 'who-has' ? 'who-has' : 'is-at'
    return `${op} ${pkt.arpPsrc} (${pkt.arpHwsrc?.toUpperCase()})${pkt.arpOp === 'who-has' && pkt.arpPdst ? ` -> ${pkt.arpPdst}` : ''}`
  }
  if (pkt.proto === 'tcp' || pkt.proto === 'udp') {
    const sport = pkt.srcPort ?? '?'
    const dport = pkt.dstPort ?? '?'
    const flags = pkt.flags ? ` [${pkt.flags}]` : ''
    return `${pkt.srcIp}:${sport} -> ${pkt.dstIp}:${dport}${flags}`
  }
  if (pkt.proto === 'dns') {
    return `${pkt.srcIp}:${pkt.srcPort} -> ${pkt.dstIp}:${pkt.dstPort} DNS Q`
  }
  return `${pkt.srcIp ?? '?'} -> ${pkt.dstIp ?? '?'}`
}

export function LivePacketsPanel({ packets, running }: Props) {
  return (
    <Card className="flex flex-col h-full bg-card/60 backdrop-blur">
      <CardHeader className="py-3 flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2">
          <Radio className={`h-4 w-4 ${running ? 'text-emerald-400 animate-pulse' : 'text-muted-foreground'}`} />
          Live Packet Stream
        </CardTitle>
        <Badge variant="outline" className="text-[10px] tabular-nums">
          {packets.length} buffered
        </Badge>
      </CardHeader>
      <CardContent className="flex-1 p-0">
        <ScrollArea className="h-[420px] md:h-[560px]">
          {packets.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-full text-muted-foreground text-sm py-16">
              <Radio className="h-8 w-8 mb-2 opacity-40" />
              <p>No packets yet.</p>
              <p className="text-xs mt-1">Click <span className="font-semibold text-foreground">Start Capture</span> to begin.</p>
            </div>
          ) : (
            <div className="font-mono text-xs">
              {packets.map((pkt) => {
                const pc = PROTO_COLORS[pkt.proto]
                return (
                  <div
                    key={pkt.id}
                    className="flex items-center gap-2 px-3 py-1.5 border-b border-border/40 hover:bg-accent/30 transition-colors"
                  >
                    <span className="text-muted-foreground tabular-nums shrink-0">{fmtTime(pkt.ts)}</span>
                    <span className="text-muted-foreground/70 tabular-nums shrink-0 w-12 text-right">#{pkt.id}</span>
                    <span
                      className={`shrink-0 inline-flex items-center justify-center px-1.5 py-0.5 rounded border text-[10px] font-bold ${pc.bg} ${pc.fg}`}
                      style={{ minWidth: '44px' }}
                    >
                      {pc.label}
                    </span>
                    <span className="flex-1 truncate">{fmtPacketLine(pkt)}</span>
                    {pkt.payloadHex && (
                      <span className="text-muted-foreground/60 text-[10px] shrink-0 hidden lg:inline-block max-w-[280px] truncate">
                        payload[{pkt.payloadHex.length / 2}]=<span className="text-muted-foreground/80">{pkt.payloadHex}</span>
                      </span>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </ScrollArea>
      </CardContent>
    </Card>
  )
}

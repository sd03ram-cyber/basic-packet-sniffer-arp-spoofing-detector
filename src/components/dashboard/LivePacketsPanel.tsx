'use client'

import { useState, useMemo } from 'react'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Radio, Filter } from 'lucide-react'
import { PROTO_COLORS, type Packet, type Proto } from '@/lib/sniffer-types'
import { PacketDetailDialog } from './PacketDetailDialog'

interface Props {
  packets: Packet[]
  running: boolean
}

const ALL_PROTOS: Proto[] = ['arp', 'tcp', 'udp', 'icmp', 'dns', 'dhcp', 'other']

function fmtTime(ts: number): string {
  const d = new Date(ts)
  return d.toLocaleTimeString('en-US', { hour12: false }) + '.' + String(d.getMilliseconds()).padStart(3, '0')
}

function fmtPacketLine(pkt: Packet): string {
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
  const [selectedPacket, setSelectedPacket] = useState<Packet | null>(null)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [activeFilters, setActiveFilters] = useState<Set<Proto>>(new Set())

  // Count packets per protocol (based on full buffer, not filtered view)
  const protoCounts = useMemo(() => {
    const counts: Record<Proto, number> = { arp: 0, tcp: 0, udp: 0, icmp: 0, dns: 0, dhcp: 0, other: 0 }
    for (const p of packets) counts[p.proto]++
    return counts
  }, [packets])

  const visiblePackets = useMemo(() => {
    if (activeFilters.size === 0) return packets
    return packets.filter((p) => activeFilters.has(p.proto))
  }, [packets, activeFilters])

  const toggleFilter = (proto: Proto) => {
    setActiveFilters((prev) => {
      const next = new Set(prev)
      if (next.has(proto)) next.delete(proto)
      else next.add(proto)
      return next
    })
  }

  const handlePacketClick = (pkt: Packet) => {
    setSelectedPacket(pkt)
    setDialogOpen(true)
  }

  return (
    <>
      <Card className="flex flex-col h-full bg-card/60 backdrop-blur">
        <CardHeader className="py-3 flex-row items-center justify-between space-y-0">
          <CardTitle className="text-sm flex items-center gap-2">
            <Radio className={`h-4 w-4 ${running ? 'text-emerald-400 animate-pulse' : 'text-muted-foreground'}`} />
            Live Packet Stream
          </CardTitle>
          <Badge variant="outline" className="text-[10px] tabular-nums">
            {visiblePackets.length}{activeFilters.size > 0 ? ` / ${packets.length}` : ''} buffered
          </Badge>
        </CardHeader>

        {/* Protocol filter chips */}
        <div className="px-3 pb-2 flex items-center gap-1.5 flex-wrap border-b border-border/40">
          <div className="flex items-center gap-1 text-[10px] text-muted-foreground mr-1">
            <Filter className="h-3 w-3" /> Filter:
          </div>
          <Button
            variant={activeFilters.size === 0 ? 'secondary' : 'ghost'}
            size="sm"
            className="h-5 px-2 text-[10px]"
            onClick={() => setActiveFilters(new Set())}
          >
            All
          </Button>
          {ALL_PROTOS.map((proto) => {
            const count = protoCounts[proto]
            if (count === 0) return null
            const pc = PROTO_COLORS[proto]
            const active = activeFilters.has(proto)
            return (
              <button
                key={proto}
                onClick={() => toggleFilter(proto)}
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-semibold transition-opacity ${
                  active ? `${pc.bg} ${pc.fg} opacity-100` : 'border-border/40 text-muted-foreground opacity-50 hover:opacity-100'
                }`}
              >
                <span>{pc.label}</span>
                <span className="tabular-nums opacity-70">{count}</span>
              </button>
            )
          })}
        </div>

        <CardContent className="flex-1 p-0">
          <ScrollArea className="h-[400px] md:h-[540px]">
            {visiblePackets.length === 0 ? (
              <div className="flex flex-col items-center justify-center h-full text-muted-foreground text-sm py-16">
                <Radio className="h-8 w-8 mb-2 opacity-40" />
                <p>{packets.length === 0 ? 'No packets yet.' : 'No packets match the active filter.'}</p>
                <p className="text-xs mt-1">
                  {packets.length === 0
                    ? <>Click <span className="font-semibold text-foreground">Start Capture</span> to begin.</>
                    : <>Click <span className="font-semibold text-foreground">All</span> to reset filters.</>
                  }
                </p>
              </div>
            ) : (
              <div className="font-mono text-xs">
                {visiblePackets.map((pkt) => {
                  const pc = PROTO_COLORS[pkt.proto]
                  return (
                    <button
                      key={pkt.id}
                      onClick={() => handlePacketClick(pkt)}
                      className="w-full text-left flex items-center gap-2 px-3 py-1.5 border-b border-border/40 hover:bg-accent/40 transition-colors cursor-pointer"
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
                    </button>
                  )
                })}
              </div>
            )}
          </ScrollArea>
        </CardContent>
      </Card>

      <PacketDetailDialog
        packet={selectedPacket}
        open={dialogOpen}
        onOpenChange={setDialogOpen}
      />
    </>
  )
}

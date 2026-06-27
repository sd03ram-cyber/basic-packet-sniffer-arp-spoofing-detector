'use client'

import {
  Dialog, DialogContent, DialogHeader, DialogTitle, DialogDescription,
} from '@/components/ui/dialog'
import { Badge } from '@/components/ui/badge'
import { Separator } from '@/components/ui/separator'
import { PROTO_COLORS, type Packet } from '@/lib/sniffer-types'

interface Props {
  packet: Packet | null
  open: boolean
  onOpenChange: (open: boolean) => void
}

function fmtTime(ts: number): string {
  return new Date(ts).toISOString()
}

function Row({ label, value, mono = true }: { label: string; value: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start gap-3 py-1.5">
      <span className="text-xs text-muted-foreground w-28 shrink-0">{label}</span>
      <span className={`text-xs flex-1 break-all ${mono ? 'font-mono' : ''}`}>{value || '—'}</span>
    </div>
  )
}

export function PacketDetailDialog({ packet, open, onOpenChange }: Props) {
  if (!packet) {
    return (
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="max-w-md">
          <DialogHeader>
            <DialogTitle>No packet selected</DialogTitle>
          </DialogHeader>
        </DialogContent>
      </Dialog>
    )
  }

  const pc = PROTO_COLORS[packet.proto]

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <span
              className={`inline-flex items-center justify-center px-2 py-0.5 rounded border text-[11px] font-bold ${pc.bg} ${pc.fg}`}
            >
              {pc.label}
            </span>
            <span>Packet #{packet.id}</span>
          </DialogTitle>
          <DialogDescription className="text-xs">
            Captured at {fmtTime(packet.ts)}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-1">
          {/* Summary */}
          <div className="rounded-md border bg-muted/30 p-3 mb-2">
            <div className="text-[10px] uppercase tracking-wide text-muted-foreground mb-1">Summary</div>
            <p className="text-sm font-mono">{packet.summary}</p>
          </div>

          {/* Link layer */}
          <div className="rounded-md border p-3">
            <div className="text-[10px] uppercase tracking-wide text-muted-foreground mb-1">Link Layer (Ethernet)</div>
            <Row label="Source MAC" value={packet.ethSrc?.toUpperCase()} />
            <Row label="Dest MAC" value={packet.ethDst?.toUpperCase()} />
          </div>

          {/* Network layer */}
          {(packet.srcIp || packet.dstIp) && (
            <div className="rounded-md border p-3">
              <div className="text-[10px] uppercase tracking-wide text-muted-foreground mb-1">Network Layer (IP)</div>
              <Row label="Source IP" value={packet.srcIp} />
              <Row label="Dest IP" value={packet.dstIp} />
              {(packet.srcPort || packet.dstPort) && (
                <>
                  <Separator className="my-1" />
                  <Row label="Source Port" value={packet.srcPort} />
                  <Row label="Dest Port" value={packet.dstPort} />
                  {packet.flags && (
                    <Row label="TCP Flags" value={
                      <Badge variant="outline" className="text-[10px] font-mono">
                        {packet.flags}
                      </Badge>
                    } />
                  )}
                </>
              )}
            </div>
          )}

          {/* ARP-specific */}
          {packet.isArp && (
            <div className="rounded-md border p-3 bg-fuchsia-500/5 border-fuchsia-500/30">
              <div className="text-[10px] uppercase tracking-wide text-fuchsia-300 mb-1">ARP Payload</div>
              <Row label="Operation" value={packet.arpOp} />
              <Row label="Sender IP" value={packet.arpPsrc} />
              <Row label="Sender MAC" value={packet.arpHwsrc?.toUpperCase()} />
              <Row label="Target IP" value={packet.arpPdst} />
              <Row label="Target MAC" value={packet.arpHwdst?.toUpperCase()} />
              {packet.arpOp === 'who-has' && packet.arpPsrc === packet.arpPdst && (
                <div className="mt-2 rounded bg-amber-500/10 border border-amber-500/30 px-2 py-1.5">
                  <span className="text-[11px] text-amber-300 font-semibold">⚠ Gratuitous ARP</span>
                  <span className="text-[11px] text-muted-foreground ml-2">psrc == pdst — proactive cache poisoning attempt</span>
                </div>
              )}
            </div>
          )}

          {/* Payload */}
          {packet.payloadHex && (
            <div className="rounded-md border p-3">
              <div className="text-[10px] uppercase tracking-wide text-muted-foreground mb-1">
                Payload ({packet.payloadHex.length / 2} bytes)
              </div>
              <pre className="text-[11px] font-mono whitespace-pre-wrap break-all leading-relaxed bg-muted/30 p-2 rounded">
                {packet.payloadHex.match(/.{1,2}/g)?.join(' ') || packet.payloadHex}
              </pre>
              {packet.payloadHex.length >= 8 && (
                <div className="mt-2 text-[11px] font-mono text-muted-foreground">
                  ASCII: <span className="text-foreground">
                    {packet.payloadHex.match(/.{1,2}/g)?.map((h: string) => {
                      const c = parseInt(h, 16)
                      return c >= 32 && c < 127 ? String.fromCharCode(c) : '·'
                    }).join('')}
                  </span>
                </div>
              )}
            </div>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}

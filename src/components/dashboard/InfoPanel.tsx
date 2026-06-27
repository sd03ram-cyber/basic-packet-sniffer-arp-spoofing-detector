'use client'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { ScrollArea } from '@/components/ui/scroll-area'
import { BookOpen, ArrowRightLeft, Layers, Network, Megaphone } from 'lucide-react'

const CHECKS = [
  {
    icon: ArrowRightLeft,
    title: 'IP→MAC Binding Change',
    tag: 'BINDING_CHANGED',
    severity: 'WARN → CRITICAL',
    description: 'An IP that previously resolved to MAC A is suddenly announced from MAC B. Whitelisted IPs escalate to CRITICAL.',
    color: 'text-amber-400',
  },
  {
    icon: Layers,
    title: 'Ethernet / ARP MAC Mismatch',
    tag: 'ETHER_ARP_MAC_MISMATCH',
    severity: 'CRITICAL',
    description: 'The Ethernet source MAC differs from the ARP sender MAC — a classic signature of raw-packet ARP spoofing.',
    color: 'text-red-400',
  },
  {
    icon: Network,
    title: 'One MAC, Many IPs',
    tag: 'MAC_MANY_IPS',
    severity: 'CRITICAL',
    description: 'A single MAC starts answering for ≥ N distinct IPs — almost certainly an attacker impersonating the gateway.',
    color: 'text-red-400',
  },
  {
    icon: Megaphone,
    title: 'Gratuitous ARP',
    tag: 'GRATUITOUS_ARP',
    severity: 'WARN',
    description: 'A "who-has <my-own-IP>" packet. Used legitimately on interface-up, but is the standard way attackers proactively poison caches.',
    color: 'text-amber-400',
  },
] as const

export function InfoPanel() {
  return (
    <Card className="flex flex-col h-full bg-card/60 backdrop-blur">
      <CardHeader className="py-3">
        <CardTitle className="text-sm flex items-center gap-2">
          <BookOpen className="h-4 w-4 text-sky-400" />
          Detection Heuristics
        </CardTitle>
      </CardHeader>
      <CardContent className="flex-1 p-0">
        <ScrollArea className="h-[260px]">
          <div className="p-3 space-y-2.5">
            {CHECKS.map((check) => (
              <div
                key={check.tag}
                className="rounded-md border border-border/50 bg-background/40 p-2.5"
              >
                <div className="flex items-center gap-2 mb-1">
                  <check.icon className={`h-4 w-4 ${check.color}`} />
                  <span className="text-xs font-semibold">{check.title}</span>
                  <span className="ml-auto text-[9px] font-mono uppercase tracking-wide px-1.5 py-0.5 rounded bg-muted text-muted-foreground">
                    {check.severity}
                  </span>
                </div>
                <p className="text-[11px] text-muted-foreground leading-relaxed">
                  {check.description}
                </p>
                <code className="text-[10px] text-violet-300 font-mono">{check.tag}</code>
              </div>
            ))}
            <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-2.5 mt-2">
              <p className="text-[11px] text-amber-200/90 leading-relaxed">
                <strong className="font-semibold">Note:</strong> This dashboard simulates traffic from the Python <code className="font-mono">scapy</code>-based tool. Real capture requires root + a network interface. The detection logic is identical.
              </p>
            </div>
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  )
}

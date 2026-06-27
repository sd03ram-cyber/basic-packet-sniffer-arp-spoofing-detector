'use client'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Badge } from '@/components/ui/badge'
import { ScrollArea } from '@/components/ui/scroll-area'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Network } from 'lucide-react'
import type { Binding } from '@/lib/sniffer-types'

interface Props {
  bindings: Binding[]
}

function fmtTime(ts: number): string {
  return new Date(ts).toLocaleTimeString('en-US', { hour12: false })
}

function isSuspiciousVendor(vendor: string): boolean {
  return /suspicious|unknown/i.test(vendor)
}

export function BindingsTable({ bindings }: Props) {
  return (
    <Card className="flex flex-col h-full bg-card/60 backdrop-blur">
      <CardHeader className="py-3 flex-row items-center justify-between space-y-0">
        <CardTitle className="text-sm flex items-center gap-2">
          <Network className="h-4 w-4 text-sky-400" />
          ARP Binding Table
        </CardTitle>
        <Badge variant="outline" className="text-[10px] tabular-nums">
          {bindings.length} hosts
        </Badge>
      </CardHeader>
      <CardContent className="flex-1 p-0">
        <ScrollArea className="h-[420px] md:h-[560px]">
          {bindings.length === 0 ? (
            <div className="flex flex-col items-center justify-center h-full text-muted-foreground text-sm py-16">
              <Network className="h-8 w-8 mb-2 opacity-40" />
              <p>No bindings observed yet.</p>
              <p className="text-xs mt-1">ARP replies will populate this table as they arrive.</p>
            </div>
          ) : (
            <Table>
              <TableHeader className="sticky top-0 bg-card/95 backdrop-blur z-10">
                <TableRow className="border-border/60 hover:bg-transparent">
                  <TableHead className="text-[10px] uppercase tracking-wide text-muted-foreground h-7 py-1">IP</TableHead>
                  <TableHead className="text-[10px] uppercase tracking-wide text-muted-foreground h-7 py-1">MAC</TableHead>
                  <TableHead className="text-[10px] uppercase tracking-wide text-muted-foreground h-7 py-1 hidden sm:table-cell">Vendor</TableHead>
                  <TableHead className="text-[10px] uppercase tracking-wide text-muted-foreground h-7 py-1 text-right">Seen</TableHead>
                  <TableHead className="text-[10px] uppercase tracking-wide text-muted-foreground h-7 py-1 text-right hidden md:table-cell">Last</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {bindings.map((b) => {
                  const suspicious = isSuspiciousVendor(b.vendor)
                  return (
                    <TableRow key={b.ip} className="border-border/30 hover:bg-accent/30">
                      <TableCell className="font-mono text-xs py-1.5">{b.ip}</TableCell>
                      <TableCell className="font-mono text-xs py-1.5">
                        <span className={suspicious ? 'text-red-300 font-semibold' : ''}>
                          {b.mac.toUpperCase()}
                        </span>
                      </TableCell>
                      <TableCell className="text-xs py-1.5 hidden sm:table-cell">
                        <span className={suspicious ? 'text-red-300' : 'text-muted-foreground'}>
                          {b.vendor}
                        </span>
                      </TableCell>
                      <TableCell className="font-mono text-xs py-1.5 text-right tabular-nums text-muted-foreground">
                        {b.count}×
                      </TableCell>
                      <TableCell className="font-mono text-xs py-1.5 text-right tabular-nums text-muted-foreground hidden md:table-cell">
                        {fmtTime(b.lastSeen)}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          )}
        </ScrollArea>
      </CardContent>
    </Card>
  )
}

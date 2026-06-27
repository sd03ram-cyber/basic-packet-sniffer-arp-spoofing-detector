'use client'

import { ShieldCheck, Github, Terminal } from 'lucide-react'
import { useSniffer } from '@/hooks/use-sniffer'
import { StatsCards } from '@/components/dashboard/StatsCards'
import { ControlBar } from '@/components/dashboard/ControlBar'
import { LivePacketsPanel } from '@/components/dashboard/LivePacketsPanel'
import { AlertsPanel } from '@/components/dashboard/AlertsPanel'
import { BindingsTable } from '@/components/dashboard/BindingsTable'
import { ProtocolChart } from '@/components/dashboard/ProtocolChart'
import { InfoPanel } from '@/components/dashboard/InfoPanel'
import { TrafficTimeline } from '@/components/dashboard/TrafficTimeline'
import { ExportButtons } from '@/components/dashboard/ExportButtons'
import { AttackStatusBanner } from '@/components/dashboard/AttackStatusBanner'
import { SCENARIO_DESCRIPTIONS } from '@/lib/sniffer-types'

export default function Home() {
  const sniffer = useSniffer()

  return (
    <div className="min-h-screen flex flex-col bg-gradient-to-b from-background via-background to-background/80">
      {/* Header */}
      <header className="border-b border-border/60 bg-card/40 backdrop-blur sticky top-0 z-30">
        <div className="max-w-[1600px] mx-auto px-4 py-3 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex items-center justify-center h-10 w-10 rounded-lg bg-gradient-to-br from-emerald-500/20 to-sky-500/20 border border-emerald-500/30">
              <ShieldCheck className="h-5 w-5 text-emerald-400" />
            </div>
            <div className="min-w-0">
              <h1 className="text-base md:text-lg font-bold tracking-tight truncate">
                ARP Guard
                <span className="ml-2 text-xs font-normal text-muted-foreground hidden sm:inline">
                  Packet Sniffer + Spoofing Detector
                </span>
              </h1>
              <p className="text-[11px] text-muted-foreground truncate">
                {SCENARIO_DESCRIPTIONS[sniffer.scenario]}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <ExportButtons
              alerts={sniffer.alerts}
              bindings={sniffer.bindings}
              stats={sniffer.stats}
              disabled={!sniffer.connected}
            />
            <div className="h-6 w-px bg-border mx-1 hidden md:block" />
            <a
              href="https://scapy.readthedocs.io/"
              target="_blank"
              rel="noopener noreferrer"
              className="hidden md:inline-flex items-center gap-1.5 text-xs text-muted-foreground hover:text-foreground transition-colors px-2 py-1 rounded-md hover:bg-accent/50"
            >
              <Terminal className="h-3.5 w-3.5" />
              Powered by Scapy
            </a>
            <a
              href="https://github.com"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center justify-center h-8 w-8 rounded-md hover:bg-accent/50 text-muted-foreground hover:text-foreground transition-colors"
              aria-label="GitHub"
            >
              <Github className="h-4 w-4" />
            </a>
          </div>
        </div>
      </header>

      {/* Main content */}
      <main className="flex-1 max-w-[1600px] w-full mx-auto px-4 py-4 space-y-4">
        {/* Control bar */}
        <ControlBar
          connected={sniffer.connected}
          running={sniffer.running}
          scenario={sniffer.scenario}
          macIpThreshold={sniffer.macIpThreshold}
          onStart={sniffer.start}
          onStop={sniffer.stop}
          onReset={sniffer.reset}
          onClearAlerts={sniffer.clearAlerts}
          onScenarioChange={sniffer.setScenario}
          onThresholdChange={sniffer.setThreshold}
        />

        {/* Attack status banner (only shows when running) */}
        <AttackStatusBanner alerts={sniffer.alerts} running={sniffer.running} />

        {/* Stats cards row */}
        <StatsCards stats={sniffer.stats} running={sniffer.running} />

        {/* Two-column main area: packets (left, larger) + alerts (right) */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-2">
            <LivePacketsPanel packets={sniffer.packets} running={sniffer.running} />
          </div>
          <div className="lg:col-span-1">
            <AlertsPanel alerts={sniffer.alerts} />
          </div>
        </div>

        {/* Traffic timeline (full width) */}
        <TrafficTimeline timeline={sniffer.timeline} running={sniffer.running} />

        {/* Bottom row: bindings + protocol chart + info */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="lg:col-span-1">
            <BindingsTable bindings={sniffer.bindings} />
          </div>
          <div className="lg:col-span-1">
            <ProtocolChart stats={sniffer.stats} />
          </div>
          <div className="lg:col-span-1">
            <InfoPanel />
          </div>
        </div>
      </main>

      {/* Footer */}
      <footer className="border-t border-border/60 bg-card/30 backdrop-blur mt-auto">
        <div className="max-w-[1600px] mx-auto px-4 py-3 flex flex-col md:flex-row items-center justify-between gap-2 text-[11px] text-muted-foreground">
          <div className="flex items-center gap-2">
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            <span>ARP Guard — Real-time network packet analysis & ARP spoofing detection</span>
          </div>
          <div className="flex items-center gap-4">
            <span>Engine: Scapy-style TypeScript simulator</span>
            <span className="hidden md:inline">•</span>
            <span className="hidden md:inline">Run only on networks you own or are authorized to monitor.</span>
          </div>
        </div>
      </footer>
    </div>
  )
}

'use client'

import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Slider } from '@/components/ui/slider'
import { Play, Square, RotateCcw, Trash2, Wifi, WifiOff } from 'lucide-react'
import { SCENARIO_LABELS, type Scenario } from '@/lib/sniffer-types'

interface Props {
  connected: boolean
  running: boolean
  scenario: Scenario
  macIpThreshold: number
  onStart: () => void
  onStop: () => void
  onReset: () => void
  onClearAlerts: () => void
  onScenarioChange: (s: Scenario) => void
  onThresholdChange: (n: number) => void
}

export function ControlBar({
  connected, running, scenario, macIpThreshold,
  onStart, onStop, onReset, onClearAlerts,
  onScenarioChange, onThresholdChange,
}: Props) {
  return (
    <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between p-3 rounded-lg border bg-card/40 backdrop-blur">
      {/* Left: connection status + start/stop */}
      <div className="flex items-center gap-2">
        <Badge
          variant="outline"
          className={
            connected
              ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
              : 'bg-red-500/10 text-red-300 border-red-500/30'
          }
        >
          {connected ? <Wifi className="h-3 w-3 mr-1" /> : <WifiOff className="h-3 w-3 mr-1" />}
          {connected ? 'WebSocket Connected' : 'Disconnected'}
        </Badge>

        <div className="h-6 w-px bg-border mx-1" />

        {running ? (
          <Button variant="destructive" size="sm" onClick={onStop} disabled={!connected}>
            <Square className="h-4 w-4 mr-1" /> Stop Capture
          </Button>
        ) : (
          <Button variant="default" size="sm" onClick={onStart} disabled={!connected}>
            <Play className="h-4 w-4 mr-1" /> Start Capture
          </Button>
        )}

        <Button variant="outline" size="sm" onClick={onReset} disabled={!connected}>
          <RotateCcw className="h-4 w-4 mr-1" /> Reset
        </Button>

        <Button
          variant="ghost"
          size="sm"
          onClick={onClearAlerts}
          disabled={!connected}
          title="Clear all alerts"
        >
          <Trash2 className="h-4 w-4 mr-1" /> Clear Alerts
        </Button>
      </div>

      {/* Right: scenario selector + threshold slider */}
      <div className="flex flex-col gap-2 md:flex-row md:items-center md:gap-4">
        <div className="flex items-center gap-2">
          <label className="text-xs text-muted-foreground whitespace-nowrap">Scenario:</label>
          <Select
            value={scenario}
            onValueChange={(v) => onScenarioChange(v as Scenario)}
            disabled={!connected || running}
          >
            <SelectTrigger className="w-[180px] h-8 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="normal">{SCENARIO_LABELS.normal}</SelectItem>
              <SelectItem value="arp-attack">{SCENARIO_LABELS['arp-attack']}</SelectItem>
              <SelectItem value="mixed">{SCENARIO_LABELS.mixed}</SelectItem>
            </SelectContent>
          </Select>
        </div>

        <div className="flex items-center gap-2 min-w-[200px]">
          <label className="text-xs text-muted-foreground whitespace-nowrap" title="Alert when one MAC answers for >= N IPs">
            MAC-IP Threshold:
          </label>
          <Slider
            value={[macIpThreshold]}
            min={0}
            max={10}
            step={1}
            onValueChange={(v) => onThresholdChange(v[0])}
            disabled={!connected}
            className="flex-1"
          />
          <span className="text-xs font-mono w-6 text-right tabular-nums">{macIpThreshold}</span>
        </div>
      </div>
    </div>
  )
}

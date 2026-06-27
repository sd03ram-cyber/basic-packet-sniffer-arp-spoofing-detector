// Shared types between frontend and the sniffer mini-service.

export type Proto = 'arp' | 'tcp' | 'udp' | 'icmp' | 'dns' | 'dhcp' | 'other'

export interface Packet {
  id: number
  ts: number
  proto: Proto
  summary: string
  srcIp?: string
  dstIp?: string
  srcMac?: string
  dstMac?: string
  srcPort?: number
  dstPort?: number
  flags?: string
  payloadHex?: string
  isArp: boolean
  arpOp?: 'who-has' | 'is-at'
  arpPsrc?: string
  arpPdst?: string
  arpHwsrc?: string
  arpHwdst?: string
  ethSrc?: string
  ethDst?: string
}

export type AlertSeverity = 'CRITICAL' | 'WARN' | 'INFO'

export interface Alert {
  id: number
  ts: number
  severity: AlertSeverity
  kind: string
  message: string
  ip?: string
  oldMac?: string
  newMac?: string
}

export interface Binding {
  ip: string
  mac: string
  vendor: string
  firstSeen: number
  lastSeen: number
  count: number
}

export interface Stats {
  packetsCaptured: number
  bytesCaptured: number
  alertsCount: number
  criticalCount: number
  warnCount: number
  bindingsCount: number
  durationSec: number
  protoCounts: Record<Proto, number>
}

export type Scenario = 'normal' | 'arp-attack' | 'mixed'

export const SCENARIO_LABELS: Record<Scenario, string> = {
  'normal': 'Normal Traffic',
  'arp-attack': 'ARP Spoof Attack',
  'mixed': 'Mixed (Normal + Attack)',
}

export const SCENARIO_DESCRIPTIONS: Record<Scenario, string> = {
  'normal': 'Clean traffic: ARP chatter, DNS lookups, HTTP requests. No anomalies expected.',
  'arp-attack': 'Scripted ARP poisoning attack against 192.168.1.1 from a rogue MAC.',
  'mixed': 'Normal traffic followed by an attack, then back to normal. Tests detection latency.',
}

// Display config for protocol colors.
export const PROTO_COLORS: Record<Proto, { fg: string; bg: string; label: string }> = {
  arp:   { fg: 'text-fuchsia-300', bg: 'bg-fuchsia-500/10  border-fuchsia-500/30',  label: 'ARP' },
  tcp:   { fg: 'text-emerald-300', bg: 'bg-emerald-500/10 border-emerald-500/30', label: 'TCP' },
  udp:   { fg: 'text-amber-300',   bg: 'bg-amber-500/10   border-amber-500/30',   label: 'UDP' },
  icmp:  { fg: 'text-sky-300',     bg: 'bg-sky-500/10     border-sky-500/30',     label: 'ICMP' },
  dns:   { fg: 'text-violet-300',  bg: 'bg-violet-500/10  border-violet-500/30',  label: 'DNS' },
  dhcp:  { fg: 'text-rose-300',    bg: 'bg-rose-500/10    border-rose-500/30',    label: 'DHCP' },
  other: { fg: 'text-zinc-300',    bg: 'bg-zinc-500/10    border-zinc-500/30',    label: 'OTHER' },
}

export const ALERT_SEVERITY_STYLES = {
  CRITICAL: { fg: 'text-red-300',     bg: 'bg-red-500/10    border-red-500/40',    badge: 'bg-red-500/20    text-red-300    border-red-500/40' },
  WARN:     { fg: 'text-amber-300',   bg: 'bg-amber-500/10  border-amber-500/40',  badge: 'bg-amber-500/20  text-amber-300  border-amber-500/40' },
  INFO:     { fg: 'text-sky-300',     bg: 'bg-sky-500/10    border-sky-500/40',    badge: 'bg-sky-500/20    text-sky-300    border-sky-500/40' },
}

// Actionable remediation advice for each alert kind.
export const REMEDIATION_TIPS: Record<string, string> = {
  BINDING_CHANGED:
    'Verify with the host owner whether the MAC change was intentional (e.g. NIC swap, DHCP renewal). If not, isolate the new MAC and inspect the switch port for an unauthorized device.',
  ETHER_ARP_MAC_MISMATCH:
    'Block the source MAC at the switch port. This is a strong signal of a raw-packet ARP spoofer. Check for tools like arpspoof or Ettercap running on the network.',
  MAC_MANY_IPS:
    'Immediately isolate this MAC — it is impersonating multiple hosts, likely the gateway. Enable Dynamic ARP Inspection (DAI) and port security on the switch.',
  GRATUITOUS_ARP:
    'Correlate with DHCP logs to confirm the sender is legitimate. If not, block the MAC. Consider deploying ARPWatch or arpon on critical segments.',
}

// Tooltips explaining each alert kind in plain English.
export const ALERT_KIND_DESCRIPTIONS: Record<string, string> = {
  BINDING_CHANGED:
    'The IP-to-MAC mapping observed on the wire has changed since the previous capture. Either a legitimate device was reconfigured or an attacker is announcing a forged mapping.',
  ETHER_ARP_MAC_MISMATCH:
    'The source MAC in the Ethernet header does not match the sender MAC in the ARP payload. Properly formed ARP packets always have these two fields identical.',
  MAC_MANY_IPS:
    'A single MAC address is responding to ARP requests for many different IPs. Only a router/gateway should do this; any other device is almost certainly an attacker impersonating the gateway.',
  GRATUITOUS_ARP:
    'A gratuitous ARP packet announces "I am IP X" without being asked. Used legitimately on interface-up but is also the standard technique to proactively poison ARP caches.',
}

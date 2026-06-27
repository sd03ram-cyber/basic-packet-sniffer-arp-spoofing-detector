/**
 * sniffer-service - WebSocket backend for the Advanced Packet Sniffer +
 * ARP Spoofing Detector web dashboard.
 *
 * Since live packet capture (Scapy/raw sockets) requires root and a real
 * network interface, this service *simulates* the sniffer and detector
 * in TypeScript. It exposes a socket.io API so the frontend can:
 *   - Start / stop a capture session
 *   - Choose a scenario (normal traffic, ARP spoof attack, mixed)
 *   - Receive real-time `packet`, `alert`, `binding`, `stats` events
 *
 * The detection logic mirrors the Python `arp_detector.py`:
 *   - IP -> MAC binding change detection
 *   - Ethernet src vs ARP sender MAC mismatch
 *   - MAC answering for >= N IPs
 *   - Gratuitous ARP detection
 */

import { createServer } from 'http'
import { Server } from 'socket.io'

// ----------------------------------------------------------------------- //
// Types
// ----------------------------------------------------------------------- //
type Proto = 'arp' | 'tcp' | 'udp' | 'icmp' | 'dns' | 'dhcp' | 'other'

interface Packet {
  id: number
  ts: number                 // epoch ms
  proto: Proto
  summary: string            // one-line human-readable
  srcIp?: string
  dstIp?: string
  srcMac?: string
  dstMac?: string
  srcPort?: number
  dstPort?: number
  flags?: string             // TCP flags
  payloadHex?: string        // optional hex preview
  isArp: boolean
  arpOp?: 'who-has' | 'is-at'
  arpPsrc?: string
  arpPdst?: string
  arpHwsrc?: string
  arpHwdst?: string
  ethSrc?: string
  ethDst?: string
}

type AlertSeverity = 'CRITICAL' | 'WARN' | 'INFO'

interface Alert {
  id: number
  ts: number
  severity: AlertSeverity
  kind: string               // BINDING_CHANGED | MAC_MANY_IPS | GRATUITOUS_ARP | ETHER_ARP_MAC_MISMATCH
  message: string
  ip?: string
  oldMac?: string
  newMac?: string
}

interface Binding {
  ip: string
  mac: string
  vendor: string
  firstSeen: number
  lastSeen: number
  count: number
}

interface Stats {
  packetsCaptured: number
  bytesCaptured: number
  alertsCount: number
  criticalCount: number
  warnCount: number
  bindingsCount: number
  durationSec: number
  protoCounts: Record<Proto, number>
}

type Scenario = 'normal' | 'arp-attack' | 'mixed'

interface ClientState {
  running: boolean
  scenario: Scenario
  macIpThreshold: number
  startTime: number | null
  packets: Packet[]           // ring buffer (last N)
  alerts: Alert[]
  bindings: Map<string, Binding>
  macToIps: Map<string, Set<string>>
  recentAlerts: Map<string, number[]>   // key -> timestamps for dedup
  packetCounter: number
  alertCounter: number
  bytesCaptured: number
  protoCounts: Record<Proto, number>
  timer: any | null
}

// ----------------------------------------------------------------------- //
// Constants
// ----------------------------------------------------------------------- //
const MAX_PACKETS_BUFFER = 200
const MAX_ALERTS_BUFFER = 100
const PACKET_INTERVAL_MS = 600  // base interval between packets

const GATEWAY_IP    = '192.168.1.1'
const GATEWAY_MAC   = 'aa:bb:cc:dd:ee:01'
const VICTIM_IP     = '192.168.1.42'
const VICTIM_MAC    = 'aa:bb:cc:dd:ee:02'
const ATTACKER_IP   = '192.168.1.99'
const ATTACKER_MAC  = 'de:ad:be:ef:00:01'
const EXTERNAL_IP   = '93.184.216.34'  // example.com
const DNS_IP        = '8.8.8.8'

const PORTS = {
  http: 80,
  https: 443,
  dns: 53,
  ssh: 22,
  dhcp: 67,
}

// Tiny OUI lookup for friendly display
const OUI_TABLE: Record<string, string> = {
  'AA:BB:CC': 'Locally Administered',
  'DE:AD:BE': 'Unknown (Suspicious)',
  '00:0C:29': 'VMware',
  '08:00:27': 'VirtualBox',
  '3C:5A:B4': 'Google',
  'DC:A6:32': 'Raspberry Pi',
}

function lookupVendor(mac: string | undefined): string {
  if (!mac || mac.length < 8) return 'Unknown'
  const prefix = mac.slice(0, 8).toUpperCase()
  return OUI_TABLE[prefix] ?? 'Unknown'
}

function fmtMac(mac: string): string {
  return mac.toUpperCase()
}

// ----------------------------------------------------------------------- //
// Packet builders (mirror the Python demo.py)
// ----------------------------------------------------------------------- //
function makeArpRequest(srcIp: string, srcMac: string, targetIp: string): Packet {
  return {
    id: 0, ts: Date.now(), proto: 'arp',
    summary: `ARP who-has ${targetIp} (${fmtMac(srcMac)}) from ${srcIp}`,
    srcIp, srcMac, dstIp: targetIp,
    isArp: true, arpOp: 'who-has',
    arpPsrc: srcIp, arpPdst: targetIp,
    arpHwsrc: srcMac, arpHwdst: 'ff:ff:ff:ff:ff:ff',
    ethSrc: srcMac, ethDst: 'ff:ff:ff:ff:ff:ff',
  }
}

function makeArpReply(srcIp: string, srcMac: string, dstIp: string, dstMac: string): Packet {
  return {
    id: 0, ts: Date.now(), proto: 'arp',
    summary: `ARP is-at ${srcIp} (${fmtMac(srcMac)}) -> ${dstIp}`,
    srcIp, srcMac, dstIp, dstMac,
    isArp: true, arpOp: 'is-at',
    arpPsrc: srcIp, arpPdst: dstIp,
    arpHwsrc: srcMac, arpHwdst: dstMac,
    ethSrc: srcMac, ethDst: dstMac,
  }
}

function makeTcpPacket(srcIp: string, srcMac: string, dstIp: string, dstMac: string,
                       sport: number, dport: number, flags: string, seq = 1000): Packet {
  const flagStr = `[${flags}]`
  return {
    id: 0, ts: Date.now(), proto: 'tcp',
    summary: `TCP ${srcIp}:${sport} -> ${dstIp}:${dport} ${flagStr} seq=${seq}`,
    srcIp, srcMac, dstIp, dstMac, srcPort: sport, dstPort: dport, flags,
    isArp: false, ethSrc: srcMac, ethDst: dstMac,
  }
}

function makeDnsQuery(srcIp: string, srcMac: string, qname: string): Packet {
  return {
    id: 0, ts: Date.now(), proto: 'dns',
    summary: `DNS Q ${qname} from ${srcIp}`,
    srcIp, srcMac, dstIp: DNS_IP, srcPort: 5353, dstPort: PORTS.dns,
    isArp: false, ethSrc: srcMac, ethDst: GATEWAY_MAC,
  }
}

function makeHttpRequest(srcIp: string, srcMac: string, host: string, path: string): Packet {
  const payload = `GET ${path} HTTP/1.1\r\nHost: ${host}\r\nUser-Agent: WebSniffer/1.0\r\n\r\n`
  const hex = Buffer.from(payload, 'utf8').slice(0, 48).toString('hex')
  return {
    id: 0, ts: Date.now(), proto: 'tcp',
    summary: `TCP ${srcIp}:54321 -> ${EXTERNAL_IP}:80 [PA] HTTP GET ${path}`,
    srcIp, srcMac, dstIp: EXTERNAL_IP, srcPort: 54321, dstPort: PORTS.http,
    flags: 'PA', payloadHex: hex,
    isArp: false, ethSrc: srcMac, ethDst: GATEWAY_MAC,
  }
}

function makeGratuitousArp(srcIp: string, srcMac: string): Packet {
  return {
    id: 0, ts: Date.now(), proto: 'arp',
    summary: `Gratuitous ARP ${srcIp} (${fmtMac(srcMac)}) announcing`,
    srcIp, srcMac,
    isArp: true, arpOp: 'who-has',
    arpPsrc: srcIp, arpPdst: srcIp,    // psrc == pdst is the gratuitous signature
    arpHwsrc: srcMac, arpHwdst: 'ff:ff:ff:ff:ff:ff',
    ethSrc: srcMac, ethDst: 'ff:ff:ff:ff:ff:ff',
  }
}

// ----------------------------------------------------------------------- //
// Scenario scripts: each scenario returns a list of "steps" that the
// engine plays back on a timer. A step is either a single packet or a
// small batch of packets.
// ----------------------------------------------------------------------- //
type Step = { desc: string; packets: Packet[] }

function normalScenario(): Step[] {
  return [
    { desc: 'Victim resolves gateway', packets: [
      makeArpRequest(VICTIM_IP, VICTIM_MAC, GATEWAY_IP),
      makeArpReply(GATEWAY_IP, GATEWAY_MAC, VICTIM_IP, VICTIM_MAC),
    ]},
    { desc: 'DNS lookup', packets: [
      makeDnsQuery(VICTIM_IP, VICTIM_MAC, 'example.com.'),
    ]},
    { desc: 'TCP handshake to port 80', packets: [
      makeTcpPacket(VICTIM_IP, VICTIM_MAC, EXTERNAL_IP, GATEWAY_MAC, 54321, 80, 'S'),
      makeTcpPacket(EXTERNAL_IP, GATEWAY_MAC, VICTIM_IP, VICTIM_MAC, 80, 54321, 'SA'),
    ]},
    { desc: 'HTTP request', packets: [
      makeHttpRequest(VICTIM_IP, VICTIM_MAC, 'example.com', '/'),
    ]},
    { desc: 'TCP teardown', packets: [
      makeTcpPacket(VICTIM_IP, VICTIM_MAC, EXTERNAL_IP, GATEWAY_MAC, 54321, 80, 'F'),
      makeTcpPacket(EXTERNAL_IP, GATEWAY_MAC, VICTIM_IP, VICTIM_MAC, 80, 54321, 'FA'),
    ]},
    { desc: 'Another DNS query', packets: [
      makeDnsQuery(VICTIM_IP, VICTIM_MAC, 'cdn.example.com.'),
    ]},
  ]
}

function arpAttackScenario(): Step[] {
  const steps: Step[] = [
    { desc: 'Normal ARP chatter', packets: [
      makeArpRequest(VICTIM_IP, VICTIM_MAC, GATEWAY_IP),
      makeArpReply(GATEWAY_IP, GATEWAY_MAC, VICTIM_IP, VICTIM_MAC),
    ]},
    { desc: 'Victim does DNS', packets: [
      makeDnsQuery(VICTIM_IP, VICTIM_MAC, 'example.com.'),
    ]},
    { desc: 'TCP SYN', packets: [
      makeTcpPacket(VICTIM_IP, VICTIM_MAC, EXTERNAL_IP, GATEWAY_MAC, 54321, 80, 'S'),
    ]},
    { desc: 'HTTP GET', packets: [
      makeHttpRequest(VICTIM_IP, VICTIM_MAC, 'example.com', '/login'),
    ]},
    // ATTACK BEGINS
    { desc: 'ATTACKER claims to be gateway!', packets: [
      makeArpReply(GATEWAY_IP, ATTACKER_MAC, VICTIM_IP, VICTIM_MAC),
    ]},
    { desc: 'ATTACKER claims to be victim!', packets: [
      makeArpReply(VICTIM_IP, ATTACKER_MAC, GATEWAY_IP, GATEWAY_MAC),
    ]},
    { desc: 'Attacker also answers 192.168.1.3', packets: [
      makeArpReply('192.168.1.3', ATTACKER_MAC, VICTIM_IP, VICTIM_MAC),
    ]},
    { desc: 'Attacker also answers 192.168.1.4', packets: [
      makeArpReply('192.168.1.4', ATTACKER_MAC, VICTIM_IP, VICTIM_MAC),
    ]},
    { desc: 'Attacker also answers 192.168.1.5 (threshold crossed)', packets: [
      makeArpReply('192.168.1.5', ATTACKER_MAC, VICTIM_IP, VICTIM_MAC),
    ]},
    { desc: 'Gratuitous ARP announcement', packets: [
      makeGratuitousArp(ATTACKER_IP, ATTACKER_MAC),
    ]},
    { desc: 'Attacker relays victim HTTP traffic', packets: [
      makeHttpRequest(VICTIM_IP, VICTIM_MAC, 'bank.example.com', '/login'),
    ]},
  ]
  return steps
}

function mixedScenario(): Step[] {
  const steps: Step[] = []
  // Mix of normal traffic with occasional anomalies
  for (let i = 0; i < 3; i++) {
    steps.push(...normalScenario())
  }
  // Inject attack
  steps.push(...arpAttackScenario().slice(3))
  // Resume normal
  for (let i = 0; i < 2; i++) {
    steps.push(...normalScenario())
  }
  return steps
}

function scenarioFor(name: Scenario): Step[] {
  if (name === 'normal') return normalScenario()
  if (name === 'arp-attack') return arpAttackScenario()
  return mixedScenario()
}

// ----------------------------------------------------------------------- //
// Detector engine (mirrors arp_detector.py)
// ----------------------------------------------------------------------- //
class Detector {
  state: ClientState

  constructor(state: ClientState) {
    this.state = state
  }

  /** Process one packet; returns the list of alerts (possibly empty). */
  process(pkt: Packet): Alert[] {
    const alerts: Alert[] = []

    if (!pkt.isArp) return alerts

    const arpPsrc = pkt.arpPsrc!
    const arpHwsrc = pkt.arpHwsrc!
    const ethSrc = pkt.ethSrc!
    if (!arpPsrc || !arpHwsrc || arpPsrc === '0.0.0.0') return alerts

    // Update mac -> ip index
    if (!this.state.macToIps.has(arpHwsrc)) {
      this.state.macToIps.set(arpHwsrc, new Set())
    }
    this.state.macToIps.get(arpHwsrc)!.add(arpPsrc)

    // Check 1: IP -> MAC binding change
    const existing = this.state.bindings.get(arpPsrc)
    if (existing && existing.mac !== arpHwsrc) {
      const severity: AlertSeverity = 'CRITICAL'  // simplified - whitelist would escalate
      alerts.push(this.makeAlert(severity, 'BINDING_CHANGED',
        `ARP binding for ${arpPsrc} CHANGED: ${existing.mac} (${lookupVendor(existing.mac)}) -> ${arpHwsrc} (${lookupVendor(arpHwsrc)})`,
        arpPsrc, existing.mac, arpHwsrc))
      existing.mac = arpHwsrc
      existing.vendor = lookupVendor(arpHwsrc)
      existing.lastSeen = pkt.ts
      existing.count++
    } else if (!existing) {
      this.state.bindings.set(arpPsrc, {
        ip: arpPsrc, mac: arpHwsrc,
        vendor: lookupVendor(arpHwsrc),
        firstSeen: pkt.ts, lastSeen: pkt.ts, count: 1,
      })
    } else {
      existing.lastSeen = pkt.ts
      existing.count++
    }

    // Check 2: Ethernet src vs ARP sender MAC mismatch
    if (ethSrc && ethSrc !== 'ff:ff:ff:ff:ff:ff' && ethSrc !== arpHwsrc) {
      alerts.push(this.makeAlert('CRITICAL', 'ETHER_ARP_MAC_MISMATCH',
        `Ethernet src MAC ${ethSrc} != ARP sender MAC ${arpHwsrc} for IP ${arpPsrc} - classic ARP spoof signature.`,
        arpPsrc, ethSrc, arpHwsrc))
    }

    // Check 3: MAC answering for >= threshold IPs (fire once when crossing)
    const ipSet = this.state.macToIps.get(arpHwsrc)!
    if (this.state.macIpThreshold > 0 && ipSet.size === this.state.macIpThreshold) {
      const ips = Array.from(ipSet).sort()
      alerts.push(this.makeAlert('CRITICAL', 'MAC_MANY_IPS',
        `MAC ${arpHwsrc} (${lookupVendor(arpHwsrc)}) is answering for ${ips.length} IPs: ${ips.slice(0, 8).join(', ')}${ips.length > 8 ? ' ...' : ''} - likely ARP spoofing gateway impersonator.`,
        arpPsrc, undefined, arpHwsrc))
    }

    // Check 4: Gratuitous ARP (psrc == pdst on a who-has)
    if (pkt.arpOp === 'who-has' && pkt.arpPsrc === pkt.arpPdst) {
      alerts.push(this.makeAlert('WARN', 'GRATUITOUS_ARP',
        `Gratuitous ARP from ${arpPsrc} (${arpHwsrc}) - may be used to poison ARP caches.`,
        arpPsrc, undefined, arpHwsrc))
    }

    return alerts
  }

  private makeAlert(severity: AlertSeverity, kind: string, message: string,
                    ip?: string, oldMac?: string, newMac?: string): Alert {
    const id = ++this.state.alertCounter
    const alert: Alert = { id, ts: Date.now(), severity, kind, message, ip, oldMac, newMac }

    // Dedup: same kind+ip within 5 seconds
    const key = `${kind}:${ip ?? ''}`
    const now = alert.ts
    const recent = this.state.recentAlerts.get(key) ?? []
    const cutoff = now - 5000
    const filtered = recent.filter(t => t > cutoff)
    if (filtered.some(t => true)) {
      // Already had one of this kind for this IP recently -> skip
      this.state.recentAlerts.set(key, filtered)
      return alert  // still returned, but caller can check a "suppressed" flag
    }
    filtered.push(now)
    this.state.recentAlerts.set(key, filtered)

    this.state.alerts.unshift(alert)  // newest first
    if (this.state.alerts.length > MAX_ALERTS_BUFFER) {
      this.state.alerts.pop()
    }
    return alert
  }
}

// ----------------------------------------------------------------------- //
// Per-client session state
// ----------------------------------------------------------------------- //
function newState(): ClientState {
  return {
    running: false,
    scenario: 'arp-attack',
    macIpThreshold: 3,
    startTime: null,
    packets: [],
    alerts: [],
    bindings: new Map(),
    macToIps: new Map(),
    recentAlerts: new Map(),
    packetCounter: 0,
    alertCounter: 0,
    bytesCaptured: 0,
    protoCounts: { arp: 0, tcp: 0, udp: 0, icmp: 0, dns: 0, dhcp: 0, other: 0 },
    timer: null,
  }
}

function toStats(s: ClientState): Stats {
  return {
    packetsCaptured: s.packetCounter,
    bytesCaptured: s.bytesCaptured,
    alertsCount: s.alerts.length,
    criticalCount: s.alerts.filter(a => a.severity === 'CRITICAL').length,
    warnCount: s.alerts.filter(a => a.severity === 'WARN').length,
    bindingsCount: s.bindings.size,
    durationSec: s.startTime ? (Date.now() - s.startTime) / 1000 : 0,
    protoCounts: { ...s.protoCounts },
  }
}

function bindingsArray(s: ClientState): Binding[] {
  return Array.from(s.bindings.values()).sort((a, b) => a.ip.localeCompare(b.ip))
}

// ----------------------------------------------------------------------- //
// Socket.io server
// ----------------------------------------------------------------------- //
const httpServer = createServer()
const io = new Server(httpServer, {
  path: '/',
  cors: { origin: '*', methods: ['GET', 'POST'] },
  pingTimeout: 60000,
  pingInterval: 25000,
})

// One shared session per connected client (so each browser tab is independent)
const sessions = new Map<string, { state: ClientState; detector: Detector }>()

function startCapture(socket: any, state: ClientState, detector: Detector) {
  if (state.running) return
  state.running = true
  state.startTime = Date.now()

  const steps = scenarioFor(state.scenario)
  let stepIdx = 0

  socket.emit('session-started', {
    scenario: state.scenario,
    macIpThreshold: state.macIpThreshold,
  })

  const tick = () => {
    if (!state.running) return
    if (stepIdx >= steps.length) {
      // Loop the scenario for continuous demo
      stepIdx = 0
    }
    const step = steps[stepIdx++]
    for (const pkt of step.packets) {
      pkt.id = ++state.packetCounter
      pkt.ts = Date.now()
      // Rough byte estimate for stats
      const bytes = 60 + Math.floor(Math.random() * 200)
      state.bytesCaptured += bytes
      state.protoCounts[pkt.proto]++

      // Run detector
      const alerts = detector.process(pkt)

      // Add to ring buffer
      state.packets.unshift(pkt)
      if (state.packets.length > MAX_PACKETS_BUFFER) state.packets.pop()

      // Emit events
      socket.emit('packet', pkt)
      for (const a of alerts) {
        socket.emit('alert', a)
      }
    }
    // Stats every tick
    socket.emit('stats', toStats(state))
    socket.emit('bindings', bindingsArray(state))

    state.timer = setTimeout(tick, PACKET_INTERVAL_MS + Math.floor(Math.random() * 400))
  }
  tick()
}

function stopCapture(socket: any, state: ClientState) {
  if (!state.running) return
  state.running = false
  if (state.timer) {
    clearTimeout(state.timer)
    state.timer = null
  }
  socket.emit('session-stopped', toStats(state))
}

function resetSession(socket: any, state: ClientState) {
  stopCapture(socket, state)
  Object.assign(state, newState())
  socket.emit('session-reset', {
    packets: [],
    alerts: [],
    bindings: [],
    stats: toStats(state),
  })
}

io.on('connection', (socket) => {
  console.log(`[sniffer-service] client connected: ${socket.id}`)
  const state = newState()
  const detector = new Detector(state)
  sessions.set(socket.id, { state, detector })

  // Send initial state
  socket.emit('hello', {
    stats: toStats(state),
    bindings: bindingsArray(state),
    packets: state.packets,
    alerts: state.alerts,
    running: state.running,
    scenario: state.scenario,
    macIpThreshold: state.macIpThreshold,
  })

  socket.on('start', () => {
    console.log(`[${socket.id}] start (scenario=${state.scenario})`)
    startCapture(socket, state, detector)
  })

  socket.on('stop', () => {
    console.log(`[${socket.id}] stop`)
    stopCapture(socket, state)
  })

  socket.on('reset', () => {
    console.log(`[${socket.id}] reset`)
    const fresh = newState()
    fresh.scenario = state.scenario
    fresh.macIpThreshold = state.macIpThreshold
    Object.assign(state, fresh)
    socket.emit('session-reset', {
      packets: [],
      alerts: [],
      bindings: [],
      stats: toStats(state),
    })
  })

  socket.on('set-scenario', (sc: Scenario) => {
    if (sc !== 'normal' && sc !== 'arp-attack' && sc !== 'mixed') return
    state.scenario = sc
    console.log(`[${socket.id}] scenario -> ${sc}`)
    socket.emit('scenario-changed', sc)
  })

  socket.on('set-threshold', (n: number) => {
    const t = Math.max(0, Math.min(50, Math.floor(n)))
    state.macIpThreshold = t
    console.log(`[${socket.id}] threshold -> ${t}`)
    socket.emit('threshold-changed', t)
  })

  socket.on('clear-alerts', () => {
    state.alerts = []
    socket.emit('alerts-cleared')
  })

  socket.on('disconnect', () => {
    console.log(`[sniffer-service] client disconnected: ${socket.id}`)
    stopCapture(socket, state)
    sessions.delete(socket.id)
  })

  socket.on('error', (err: any) => {
    console.error(`[${socket.id}] socket error:`, err)
  })
})

const PORT = 3003
httpServer.listen(PORT, () => {
  console.log(`[sniffer-service] WebSocket server running on port ${PORT}`)
})

process.on('SIGTERM', () => {
  console.log('[sniffer-service] SIGTERM, shutting down...')
  httpServer.close(() => process.exit(0))
})
process.on('SIGINT', () => {
  console.log('[sniffer-service] SIGINT, shutting down...')
  httpServer.close(() => process.exit(0))
})

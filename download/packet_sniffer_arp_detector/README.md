# Advanced Packet Sniffer + ARP Spoofing Detector

A Python-based network security tool built on top of [Scapy](https://scapy.readthedocs.io/)
that captures live network traffic, pretty-prints it in real time, and
detects ARP spoofing / ARP poisoning attacks on the local network.

> **Problem being solved.** ARP spoofing (a.k.a. ARP poisoning) is a
> common technique attackers use on local networks to intercept,
> redirect, or modify traffic. Detecting it in real time — by watching
> for IP-to-MAC mapping changes, gratuitous ARP, MAC-IP-mismatch, and
> one-MAC-many-IPs patterns — lets network administrators spot
> man-in-the-middle attacks before they cause damage.

---

## Features

### Packet Sniffer (`sniff` mode)
- Live capture via Scapy with optional BPF filter (`-f "tcp port 80"`)
- Color-coded one-line-per-packet output (timestamp, proto, src→dst, flags, ports, payload preview)
- Protocol-aware decoding: ARP / TCP / UDP / ICMP / DNS / DHCP / IPv6 / Raw
- TCP flags color-coded (SYN / SYN-ACK / RST / FIN / PSH)
- Service-name resolution for well-known ports (`80/http`, `53/domain`, `22/ssh` …)
- Save captured packets to a standard `.pcap` file for later analysis in Wireshark
- Display-protocol filter (`--protocols arp,tcp,dns`) — packets still go to detector & pcap

### ARP Spoofing Detector (`detect` / `combined` modes)
Four independent detection heuristics, each producing a structured alert:

| Check | Tag | Severity | What it catches |
|-------|-----|----------|-----------------|
| IP→MAC binding change | `BINDING_CHANGED` | WARN (CRITICAL if whitelisted) | An IP that used to belong to MAC `A` now announces MAC `B` |
| Ethernet src ≠ ARP sender MAC | `ETHER_ARP_MAC_MISMATCH` | CRITICAL | Classic ARP-spoof signature: attacker rewrites Ether header but forgets to fix ARP payload |
| MAC answering for ≥ N IPs | `MAC_MANY_IPS` | CRITICAL | Attacker impersonating the gateway (or many hosts) from a single NIC |
| Gratuitous ARP announcement | `GRATUITOUS_ARP` | WARN | `who-has <my-own-IP>` — often used to poison caches proactively |

- **Whitelist support**: trusted `IP MAC` pairs in a plain-text file. Binding changes for whitelisted IPs escalate to CRITICAL.
- **Active verification** (`--verify`): when a binding change is observed, the detector sends its own `who-has` ARP request and compares the reply MAC to the suspicious one. Confirms the spoof in real time.
- **Per-IP de-duplication**: same kind+IP within 5 seconds is suppressed so the console doesn't flood.
- **JSON state export** (`--json-state state.json`): machine-readable summary of all bindings & alerts for downstream tooling.

### Utilities
- `demo` mode — replays 14 scripted packets (incl. a simulated ARP-spoof attack) through the *same* code paths as live capture. **No root, no real traffic, no extra dependencies.** Perfect for trying the tool out.
- `list-ifaces` — show available network interfaces and their IPs.
- `replay <pcap>` — feed a saved `.pcap` file back through the sniffer/detector for forensic analysis.

---

## Quick start

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Try the offline demo (no root needed!)
python3 main.py demo

# 3. List your interfaces
python3 main.py list-ifaces

# 4. Run real detection (needs root / CAP_NET_RAW)
sudo python3 main.py detect -i eth0 --whitelist whitelist.example.txt --verify

# 5. Or combined sniff + detect with PCAP and JSON state export
sudo python3 main.py combined -i eth0 \
    -o capture.pcap \
    --logfile session.log \
    --json-state state.json
```

---

## CLI reference

```
usage: arp-sniffer [-h] {sniff,detect,combined,demo,list-ifaces,replay} ...
```

### `demo`
Run an offline scripted demo. **No root needed.**
```bash
python3 main.py demo [-v] [-o output.pcap]
```

### `list-ifaces`
List available network interfaces (so you know what to pass to `-i`).
```bash
python3 main.py list-ifaces
```

### `sniff` — capture & pretty-print only
```bash
sudo python3 main.py sniff \
    -i <interface> \
    [-f <bpf-filter>] \
    [-c <count>]            # 0 = unlimited (Ctrl-C to stop)
    [-o <output.pcap>] \
    [--logfile <file.log>] \
    [--protocols arp,tcp,udp,icmp,dns,dhcp,other] \
    [--no-payload]          # hide hex payload preview
    [--yes]                 # skip ethical-notice prompt
    [-v]
```

### `detect` — ARP spoofing detection only
```bash
sudo python3 main.py detect \
    -i <interface> \
    [--whitelist <file>]            # IP MAC pairs, one per line
    [--mac-ip-threshold <N>]        # default 5; 0 disables
    [--verify]                      # active ARP who-has verification
    [-f arp]                        # default BPF filter is arp-only
    [-o <output.pcap>] \
    [--logfile <file.log>] \
    [--yes] [-v]
```

### `combined` — sniff + detect + everything
All options from `sniff` and `detect`, plus:
```bash
    [--json-state <state.json>]     # final detector state as JSON
```

### `replay` — forensic analysis of a saved PCAP
```bash
python3 main.py replay <input.pcap> \
    [--detect]                  # also run ARP detector on the packets
    [--json-state <state.json>]
    [-v]
```

---

## Whitelist file format

Plain text, one entry per line, comments with `#`:

```
# IP  MAC
192.168.1.1     aa:bb:cc:dd:ee:01    # gateway
192.168.1.42    aa:bb:cc:dd:ee:02    # my laptop
```

When the detector sees a *different* MAC for any of these IPs, the alert
severity escalates from `WARN` to `CRITICAL`.

---

## Detection logic in detail

### 1. IP → MAC binding change (`BINDING_CHANGED`)
The detector maintains a live `IP → MAC` table observed on the wire. When an
IP that previously resolved to MAC `A` is suddenly announced from MAC `B`,
an alert is raised. If the IP is in the whitelist, severity is `CRITICAL`.

### 2. Ethernet-src ≠ ARP-sender-MAC (`ETHER_ARP_MAC_MISMATCH`)
A properly formed ARP reply has the same MAC in both the Ethernet header
(`Ether.src`) and the ARP payload (`ARP.hwsrc`). Attackers using raw packet
injection sometimes forget to keep them in sync, producing an instant
signature.

### 3. One MAC answering for many IPs (`MAC_MANY_IPS`)
If a single MAC starts answering ARP replies for `N` distinct IPs (default
`N=5`), it's almost certainly an attacker impersonating the gateway (or
sweeping the network). The alert fires once, when the threshold is first
crossed.

### 4. Gratuitous ARP (`GRATUITOUS_ARP`)
A gratuitous ARP packet is one where `psrc == pdst` — i.e. "who has my own
IP?". It's used legitimately for cache warmup on interface-up, but is also
the standard way attackers proactively poison ARP caches. Each occurrence
is logged.

### Active verification (`--verify`)
When a binding change is detected, the detector can send its own ARP
`who-has` request for the suspicious IP and compare the answer:

- If the answer matches the *new* (suspicious) MAC, the change may be legit
  (e.g. DHCP renewal). Alert message notes "who-has confirms new MAC".
- If the answer matches the *old* MAC, the spoof is confirmed — the new
  packet was a forged reply. Severity is escalated to `CRITICAL` and the
  message notes `VERIFIED via who-has`.

---

## Output sample (from `python3 main.py demo`)

```
12:46:00 #1    ARP  who-has 192.168.1.42 (AA:BB:CC:DD:EE:02) -> 192.168.1.1
12:46:00 #2    ARP  is-at  192.168.1.1 (AA:BB:CC:DD:EE:01)
12:46:00 #3    UDP   192.168.1.42:5353/mdns -> 8.8.8.8:53/domain DNS Q example.com.
12:46:00 #4    TCP   192.168.1.42:54321 -> 93.184.216.34:80/http [S] seq=1000 ack=0 win=8192
12:46:00 #5    TCP   192.168.1.42:80/http -> 93.184.216.34:54321 [SA] seq=1000 ack=0 win=8192
12:46:00 #6    TCP   192.168.1.42:54321 -> 93.184.216.34:80/http [PA] seq=2000 ack=1 win=8192 payload[79]=47455420...

12:46:00 [CRITICAL] ARP binding for 192.168.1.1 CHANGED: AA:BB:CC:DD:EE:01 -> DE:AD:BE:EF:00:01  [IP is in whitelist!]
12:46:00 [CRITICAL] ARP binding for 192.168.1.42 CHANGED: AA:BB:CC:DD:EE:02 -> DE:AD:BE:EF:00:01  [IP is in whitelist!]
12:46:00 [CRITICAL] MAC DE:AD:BE:EF:00:01 is answering for 3 IPs: 192.168.1.1, 192.168.1.3, 192.168.1.42 - likely an ARP spoofing gateway impersonator.
12:46:00 [WARN]     Gratuitous ARP from 192.168.1.99 (DE:AD:BE:EF:00:01) - may be used to poison ARP caches.
```

---

## Project structure

```
packet_sniffer_arp_detector/
├── main.py                  # CLI entry point with argparse
├── sniffer.py               # Packet capture, parsing, PCAP writer
├── arp_detector.py          # ARP spoofing detection engine
├── utils.py                 # Color output, logging, MAC/vendor helpers
├── demo.py                  # Offline scripted demo (no root needed)
├── requirements.txt         # scapy
├── whitelist.example.txt    # Sample whitelist file
└── README.md                # This file
```

---

## Permissions

Live packet capture requires elevated privileges on every OS:

- **Linux**: `sudo` OR `sudo setcap cap_net_raw,cap_net_admin+eip $(which python3)`
- **macOS**: `sudo`
- **Windows**: Install [Npcap](https://npcap.com/) with WinPcap compatibility, then run as Administrator.

The `demo`, `list-ifaces`, and `replay` subcommands do **not** require root.

---

## Ethical notice

Run this tool **only on networks you own or have explicit written
permission to monitor.** Packet capture and ARP probing may be illegal or
violate acceptable-use policies in many environments. The authors take no
responsibility for misuse.

---

## Educational use

This tool is intentionally written to be readable and hackable. It's a
good starting point for learning about:

- The ARP protocol (RFC 826) and how ARP tables work on LANs
- How man-in-the-middle attacks via ARP spoofing actually function
- How to use Scapy for packet capture, crafting, and analysis
- Defensive detection heuristics for LAN-level attacks

Try `python3 main.py demo -v` first to see the full detection pipeline
in action with annotated debug output.

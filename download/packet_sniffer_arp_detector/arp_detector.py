"""
arp_detector.py - ARP Spoofing Detection engine.

The detector maintains an IP -> MAC binding table observed on the wire and
raises alerts when:

  1. An IP address appears with a NEW MAC that differs from the
     previously observed binding (potential ARP spoof / IP takeover).
  2. The same MAC is observed answering for many IPs (potential
     attacker impersonating multiple victims).
  3. A gratuitous ARP packet is seen (ARP announcement that may be
     used to poison caches).
  4. The sender MAC in the Ethernet header does not match the
     sender MAC inside the ARP payload (a classic spoofing signature).

The detector can optionally validate suspected spoofing events by sending
its own ARP "who-has" request and comparing the reply against the
suspicious binding.

Importing this module requires scapy. The module exposes a clean class
`ARPDetector` that can be driven either by live `sniff()` callbacks or
by feeding it parsed packets one at a time (useful in tests/demo mode).
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Callable, Dict, Deque, List, Optional, Set, Tuple

from scapy.all import ARP, Ether, IP, conf, srp1

from utils import Color, Logger, format_mac, lookup_vendor, is_multicast_mac


# --------------------------------------------------------------------------- #
# Data classes
# --------------------------------------------------------------------------- #
@dataclass
class Binding:
    """An observed IP -> MAC mapping with first/last seen timestamps."""
    ip: str
    mac: str
    first_seen: float
    last_seen: float
    count: int = 1
    vendor: str = ""

    def update(self, mac: str) -> None:
        self.mac = mac
        self.last_seen = time.time()
        self.count += 1
        self.vendor = lookup_vendor(mac)


@dataclass
class Alert:
    """A structured alert produced by the detector."""
    severity: str            # "INFO" | "WARN" | "CRITICAL"
    kind: str                # short machine-readable tag
    message: str
    ip: Optional[str] = None
    old_mac: Optional[str] = None
    new_mac: Optional[str] = None
    timestamp: float = field(default_factory=time.time)


# --------------------------------------------------------------------------- #
# Detector
# --------------------------------------------------------------------------- #
class ARPDetector:
    """
    Stateful ARP spoofing detector.

    Parameters
    ----------
    logger : Logger
        Output sink.
    whitelist : dict[str, str] | None
        IP -> MAC pairs considered trusted. Changes from these bindings
        will always be alerted at CRITICAL severity.
    mac_ip_threshold : int
        If a single MAC answers for >= this many distinct IPs, raise an
        alert (default 5). Set to 0 to disable.
    verify_with_arp : bool
        If True, when a binding change is observed the detector sends an
        ARP who-has request itself and compares the reply to the
        suspicious MAC. Requires root / raw socket privileges.
    verify_timeout : float
        Timeout (seconds) for the verification ARP request.
    history_size : int
        How many recent alerts per-IP to keep for de-duplication.
    """

    def __init__(
        self,
        logger: Logger,
        whitelist: Optional[Dict[str, str]] = None,
        mac_ip_threshold: int = 5,
        verify_with_arp: bool = False,
        verify_timeout: float = 1.0,
        history_size: int = 5,
    ) -> None:
        self.log = logger
        self.whitelist: Dict[str, str] = {
            ip: format_mac(mac) for ip, mac in (whitelist or {}).items()
        }
        self.mac_ip_threshold = mac_ip_threshold
        self.verify_with_arp = verify_with_arp
        self.verify_timeout = verify_timeout
        self.history_size = history_size

        # ip -> Binding
        self.bindings: Dict[str, Binding] = {}
        # mac -> set of ips
        self.mac_to_ips: Dict[str, Set[str]] = defaultdict(set)
        # per-IP recent alert kinds+times for de-dup
        self._recent_alerts: Dict[str, Deque[Tuple[str, float]]] = defaultdict(deque)
        # all alerts
        self.alerts: List[Alert] = []
        # packets processed counter
        self.pkts_seen = 0

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def process_packet(self, pkt) -> Optional[Alert]:
        """Feed one scapy packet to the detector. Returns an Alert if one
        was raised for this packet, else None."""
        self.pkts_seen += 1

        if not pkt.haslayer(ARP):
            return None
        arp = pkt[ARP]

        # Only process ARP replies (is-at) and gratuitous ARP.  Requests
        # (who-has) are normal chatter; the sender's IP/MAC binding is
        # still useful so we record it too.
        self._record_binding(arp.psrc, arp.hwsrc)

        alert: Optional[Alert] = None

        # --- Check 1: Ethernet src MAC vs ARP sender MAC mismatch --- #
        if pkt.haslayer(Ether):
            eth_src = format_mac(pkt[Ether].src)
            arp_src = format_mac(arp.hwsrc)
            if eth_src != arp_src and not is_multicast_mac(eth_src):
                alert = Alert(
                    severity="CRITICAL",
                    kind="ETHER_ARP_MAC_MISMATCH",
                    ip=arp.psrc,
                    old_mac=eth_src,
                    new_mac=arp_src,
                    message=(
                        f"Ethernet src MAC {eth_src} != ARP sender MAC "
                        f"{arp_src} for IP {arp.psrc} - classic ARP spoof "
                        f"signature."
                    ),
                )

        # --- Check 2: Gratuitous ARP --- #
        if self._is_gratuitous(arp):
            alert = Alert(
                severity="WARN",
                kind="GRATUITOUS_ARP",
                ip=arp.psrc,
                new_mac=format_mac(arp.hwsrc),
                message=(
                    f"Gratuitous ARP from {arp.psrc} ({format_mac(arp.hwsrc)}) "
                    f"- may be used to poison ARP caches."
                ),
            )

        # --- Check 3: MAC answering for too many IPs --- #
        # Only alert when the threshold is first crossed, not on every
        # subsequent packet.  We detect "first crossing" by checking that
        # the count BEFORE this packet was added was threshold-1.
        mac_norm = format_mac(arp.hwsrc)
        ip_set = self.mac_to_ips[mac_norm]
        # ip_set already contains arp.psrc at this point (added in _record_binding)
        if (self.mac_ip_threshold
                and len(ip_set) == self.mac_ip_threshold
                and len(ip_set) >= self.mac_ip_threshold):
            ips = sorted(ip_set)
            alert = Alert(
                severity="CRITICAL",
                kind="MAC_MANY_IPS",
                ip=arp.psrc,
                new_mac=mac_norm,
                message=(
                    f"MAC {mac_norm} ({lookup_vendor(mac_norm)}) "
                    f"is answering for {len(ips)} IPs: {', '.join(ips[:8])}"
                    f"{' ...' if len(ips) > 8 else ''} - likely an ARP "
                    f"spoofing gateway impersonator."
                ),
            )

        if alert:
            self._emit(alert)
        return alert

    def get_state_snapshot(self) -> Dict:
        """Return a JSON-serializable snapshot of current state."""
        return {
            "bindings_count": len(self.bindings),
            "alerts_count": len(self.alerts),
            "critical_count": sum(1 for a in self.alerts if a.severity == "CRITICAL"),
            "warn_count":     sum(1 for a in self.alerts if a.severity == "WARN"),
            "bindings": [
                {
                    "ip": b.ip, "mac": b.mac, "vendor": b.vendor,
                    "first_seen": b.first_seen, "last_seen": b.last_seen,
                    "count": b.count,
                }
                for b in self.bindings.values()
            ],
            "alerts": [
                {
                    "severity": a.severity, "kind": a.kind,
                    "message": a.message, "ip": a.ip,
                    "old_mac": a.old_mac, "new_mac": a.new_mac,
                    "timestamp": a.timestamp,
                }
                for a in self.alerts
            ],
        }

    def print_summary(self) -> None:
        """Print a final summary of bindings and alerts."""
        self.log.info(f"=== ARP Detector Summary ===")
        self.log.info(f"Packets seen      : {self.pkts_seen}")
        self.log.info(f"Bindings tracked  : {len(self.bindings)}")
        self.log.info(f"Alerts raised     : {len(self.alerts)} "
                      f"(CRITICAL={sum(1 for a in self.alerts if a.severity=='CRITICAL')}, "
                      f"WARN={sum(1 for a in self.alerts if a.severity=='WARN')})")

        if self.bindings:
            self.log.info("--- Known IP/MAC bindings ---")
            for b in sorted(self.bindings.values(), key=lambda x: x.ip):
                self.log.info(
                    f"  {b.ip:<16} -> {b.mac}  [{b.vendor}]  "
                    f"seen {b.count}x  last {time.ctime(b.last_seen)[11:19]}"
                )

        if self.alerts:
            self.log.info("--- Alerts ---")
            for a in self.alerts:
                color = (Color.RED if a.severity == "CRITICAL"
                         else Color.YELLOW)
                self.log._console(f"[{a.severity}] {a.message}", color)

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #
    def _record_binding(self, ip: str, mac: str) -> Optional[Alert]:
        """Record an observed IP->MAC binding. Returns an Alert if the
        binding changed (or None if this is a fresh/unchanged binding)."""
        if not ip or not mac or ip == "0.0.0.0":
            return None
        mac = format_mac(mac)

        # MAC -> IP set update
        self.mac_to_ips[mac].add(ip)

        existing = self.bindings.get(ip)
        if existing is None:
            # New binding
            self.bindings[ip] = Binding(
                ip=ip, mac=mac,
                first_seen=time.time(), last_seen=time.time(),
                vendor=lookup_vendor(mac),
            )
            self.log.debug(f"New binding: {ip} -> {mac} [{lookup_vendor(mac)}]")
            return None

        if existing.mac == mac:
            existing.last_seen = time.time()
            existing.count += 1
            return None

        # --- Binding changed! --- #
        old_mac = existing.mac
        severity = "CRITICAL" if ip in self.whitelist else "WARN"
        alert = Alert(
            severity=severity,
            kind="BINDING_CHANGED",
            ip=ip,
            old_mac=old_mac,
            new_mac=mac,
            message=(
                f"ARP binding for {ip} CHANGED: {old_mac} "
                f"({lookup_vendor(old_mac)}) -> {mac} ({lookup_vendor(mac)})"
                + (f"  [IP is in whitelist!]" if severity == "CRITICAL" else "")
            ),
        )

        # Optional verification via ARP who-has
        if self.verify_with_arp:
            verified_mac = self._verify_with_arp(ip)
            if verified_mac and verified_mac != mac:
                alert.message += (
                    f"  [VERIFIED via who-has: real MAC = {verified_mac}]"
                )
                alert.severity = "CRITICAL"
            elif verified_mac == mac:
                alert.message += "  [who-has confirms new MAC - may be legit]"

        existing.update(mac)
        self._emit(alert)
        return alert

    def _is_gratuitous(self, arp: ARP) -> bool:
        """A gratuitous ARP asks for its own IP (psrc == pdst)."""
        return (arp.op == 1  # who-has
                and arp.psrc == arp.pdst
                and arp.psrc != "0.0.0.0")

    def _verify_with_arp(self, ip: str) -> Optional[str]:
        """Send an ARP who-has for `ip` and return the answered MAC."""
        try:
            ans = srp1(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1, pdst=ip),
                timeout=self.verify_timeout, verbose=0,
            )
            if ans and ans.haslayer(ARP):
                return format_mac(ans[ARP].hwsrc)
        except PermissionError:
            self.log.warn("ARP verification requires root privileges; skipping.")
        except Exception as e:
            self.log.debug(f"ARP verification failed: {e}")
        return None

    def _emit(self, alert: Alert) -> None:
        """Log an alert, with de-duplication so we don't spam the same
        kind+IP within 5 seconds."""
        key = f"{alert.kind}:{alert.ip or ''}"
        now = time.time()
        dq = self._recent_alerts[key]
        # Drop old entries
        while dq and now - dq[0][1] > 5.0:
            dq.popleft()
        # Same kind in last 5s for same IP -> skip
        if any(k == alert.kind for k, _ in dq):
            self.log.debug(f"Suppressed duplicate alert: {alert.kind} {alert.ip}")
            return
        dq.append((alert.kind, now))
        self.alerts.append(alert)

        if alert.severity == "CRITICAL":
            self.log.alert(f"[{alert.kind}] {alert.message}")
        elif alert.severity == "WARN":
            self.log.warn(f"[{alert.kind}] {alert.message}")
        else:
            self.log.info(f"[{alert.kind}] {alert.message}")

"""
sniffer.py - Packet capture, protocol parsing, and PCAP export.

The Sniffer class wraps scapy's `sniff()` call and routes every captured
packet to:
  * A pretty-printer (one-line per packet, color-coded by protocol).
  * An optional ARPDetector instance (for ARP spoofing detection).
  * An optional PCAP writer (scapy.wrpcap).

The class can also be driven without live capture: call `process_packet()`
manually for each packet (used by demo mode and tests).
"""

from __future__ import annotations

import os
import time
from typing import Callable, List, Optional

from scapy.all import (
    ARP, DHCP, DNS, Ether, ICMP, IP, IPv6, TCP, UDP,
    Raw, sniff, wrpcap, conf,
)

from utils import Color, Logger, human_size, proto_name, port_service, format_mac


# --------------------------------------------------------------------------- #
# Sniffer
# --------------------------------------------------------------------------- #
class Sniffer:
    """
    A configurable packet sniffer.

    Parameters
    ----------
    interface : str | None
        Network interface name (e.g. "eth0"). If None, scapy picks default.
    bpf_filter : str | None
        BPF filter expression, e.g. "tcp port 80".
    count : int
        Number of packets to capture (0 = unlimited, Ctrl-C to stop).
    pcap_file : str | None
        If set, all captured packets are written to this PCAP file.
    detector : object | None
        An ARPDetector instance (or anything with `process_packet(pkt)`).
    show_payload : bool
        If True, show a hex preview of the payload for each packet.
    protocols : set[str] | None
        Optional whitelist of protocols to display.  Members are
        lowercase strings: "arp", "tcp", "udp", "icmp", "dns", "dhcp",
        "other".  Packets that don't match are still processed by the
        detector and pcap writer (filter is display-only).
    """

    def __init__(
        self,
        logger: Logger,
        interface: Optional[str] = None,
        bpf_filter: Optional[str] = None,
        count: int = 0,
        pcap_file: Optional[str] = None,
        detector=None,
        show_payload: bool = False,
        protocols: Optional[set] = None,
    ) -> None:
        self.log = logger
        self.interface = interface
        self.bpf_filter = bpf_filter
        self.count = count
        self.pcap_file = pcap_file
        self.detector = detector
        self.show_payload = show_payload
        self.protocols = protocols or {"arp", "tcp", "udp", "icmp",
                                       "dns", "dhcp", "other"}

        self._pcap_buffer: List = []
        self._pcap_flush_every = 50
        self.captured_count = 0
        self.bytes_captured = 0
        self.start_time: Optional[float] = None
        self._stop = False

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    def run(self) -> None:
        """Start live capture. Blocks until count reached or Ctrl-C."""
        self._stop = False
        self.start_time = time.time()
        self.log.info(f"Starting capture on interface "
                      f"'{self.interface or 'default'}'"
                      f"{f' filter={self.bpf_filter!r}' if self.bpf_filter else ''}"
                      f"{f' count={self.count}' if self.count else ' count=unlimited'}")
        if self.pcap_file:
            self.log.info(f"Packets will be saved to: {self.pcap_file}")

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                count=self.count or 0,
                prn=self._callback,
                store=False,
                stop_filter=lambda _: self._stop,
            )
        except KeyboardInterrupt:
            self.log.warn("Capture interrupted by user (Ctrl-C).")
        except PermissionError:
            self.log.error("Permission denied. Live capture requires root "
                           "or CAP_NET_RAW. Try: sudo python3 main.py ...")
        except OSError as e:
            self.log.error(f"Capture failed: {e}")
            self.log.error(f"Available interfaces: {self._list_interfaces()}")
        finally:
            self._flush_pcap()
            self.print_stats()

    def stop(self) -> None:
        """Signal the sniffer to stop at the next packet."""
        self._stop = True

    def flush(self) -> None:
        """Flush any buffered packets to the PCAP file (if any)."""
        self._flush_pcap()

    def process_packet(self, pkt) -> None:
        """Process one packet (used by demo mode / tests)."""
        if self.start_time is None:
            self.start_time = time.time()
        self._callback(pkt)

    def print_stats(self) -> None:
        elapsed = time.time() - (self.start_time or time.time())
        pps = (self.captured_count / elapsed) if elapsed > 0 else 0
        self.log.info("=== Sniffer Statistics ===")
        self.log.info(f"Packets captured : {self.captured_count}")
        self.log.info(f"Bytes captured   : {human_size(self.bytes_captured)}")
        self.log.info(f"Duration         : {elapsed:.2f}s "
                      f"({pps:.1f} pkt/s)")

    # ------------------------------------------------------------------ #
    # Internals
    # ------------------------------------------------------------------ #
    def _callback(self, pkt) -> None:
        self.captured_count += 1
        self.bytes_captured += len(pkt)

        # 1) Detector (always feed, even if display-filtered out)
        if self.detector is not None:
            try:
                self.detector.process_packet(pkt)
            except Exception as e:
                self.log.debug(f"Detector error: {e}")

        # 2) PCAP buffering
        if self.pcap_file:
            self._pcap_buffer.append(pkt)
            if len(self._pcap_buffer) >= self._pcap_flush_every:
                self._flush_pcap()

        # 3) Pretty print
        line, proto_tag = self._format_packet(pkt)
        if proto_tag in self.protocols:
            print(line, flush=True)

    def _format_packet(self, pkt) -> tuple:
        """Return (formatted_one_liner, protocol_tag)."""
        ts = time.strftime("%H:%M:%S")
        proto_tag = "other"
        parts: List[str] = []

        # Ethernet layer (link-layer src/dst)
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            src_mac = format_mac(eth.src)
            dst_mac = format_mac(eth.dst)
        else:
            src_mac = dst_mac = "??"

        if pkt.haslayer(IP):
            ip = pkt[IP]
            src, dst = ip.src, ip.dst
            ttl = ip.ttl
            proto = proto_name(ip.proto)
            proto_tag = proto.lower()
            parts.append(f"{Color.CYAN}{proto:<5}{Color.RESET}")

            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                proto_tag = "tcp"
                sport_svc = port_service(tcp.sport, "tcp")
                dport_svc = port_service(tcp.dport, "tcp")
                sport_str = f"{tcp.sport}" + (f"/{sport_svc}" if sport_svc else "")
                dport_str = f"{tcp.dport}" + (f"/{dport_svc}" if dport_svc else "")
                flags = self._tcp_flags(tcp.flags)
                parts.append(
                    f"{Color.GREEN}{src}{Color.RESET}:{Color.YELLOW}{sport_str}{Color.RESET} "
                    f"-> {Color.GREEN}{dst}{Color.RESET}:{Color.YELLOW}{dport_str}{Color.RESET} "
                    f"{flags} seq={tcp.seq} ack={tcp.ack} win={tcp.window}"
                )
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                proto_tag = "udp"
                sport_svc = port_service(udp.sport, "udp")
                dport_svc = port_service(udp.dport, "udp")
                sport_str = f"{udp.sport}" + (f"/{sport_svc}" if sport_svc else "")
                dport_str = f"{udp.dport}" + (f"/{dport_svc}" if dport_svc else "")
                parts.append(
                    f"{Color.GREEN}{src}{Color.RESET}:{Color.YELLOW}{sport_str}{Color.RESET} "
                    f"-> {Color.GREEN}{dst}{Color.RESET}:{Color.YELLOW}{dport_str}{Color.RESET} "
                    f"len={udp.len}"
                )
                if pkt.haslayer(DNS):
                    proto_tag = "dns"
                    dns = pkt[DNS]
                    if dns.qr == 0:
                        qname = dns.qd.qname.decode(errors="replace") if dns.qd else "?"
                        parts.append(f"DNS Q {qname}")
                    else:
                        parts.append(f"DNS R id={dns.id}")
                elif pkt.haslayer(DHCP):
                    proto_tag = "dhcp"
                    parts.append("DHCP")
            elif pkt.haslayer(ICMP):
                icmp = pkt[ICMP]
                proto_tag = "icmp"
                parts.append(
                    f"{Color.GREEN}{src}{Color.RESET} -> {Color.GREEN}{dst}{Color.RESET} "
                    f"ICMP type={icmp.type} code={icmp.code}"
                )
            else:
                parts.append(
                    f"{Color.GREEN}{src}{Color.RESET} -> {Color.GREEN}{dst}{Color.RESET} "
                    f"{proto} ttl={ttl} len={ip.len}"
                )

            # Payload preview
            if self.show_payload and pkt.haslayer(Raw):
                raw = bytes(pkt[Raw].load)
                preview = raw[:48].hex()
                preview_str = preview + ("..." if len(raw) > 48 else "")
                parts.append(f"{Color.GRAY}payload[{len(raw)}]={preview_str}{Color.RESET}")

        elif pkt.haslayer(ARP):
            arp = pkt[ARP]
            proto_tag = "arp"
            op = "who-has" if arp.op == 1 else "is-at"
            parts.append(
                f"{Color.MAGENTA}ARP  {Color.RESET}"
                f"{op} {Color.GREEN}{arp.psrc}{Color.RESET} "
                f"({format_mac(arp.hwsrc)}) "
                + (f"-> {Color.GREEN}{arp.pdst}{Color.RESET}"
                   if arp.op == 1 else "")
            )
        elif pkt.haslayer(IPv6):
            proto_tag = "other"
            parts.append(f"{Color.CYAN}IPv6 {Color.RESET}{pkt[IPv6].src} -> {pkt[IPv6].dst}")
        else:
            parts.append(f"{Color.GRAY}OTHER len={len(pkt)}{Color.RESET}")

        # Prepend timestamp & packet number
        header = (f"{Color.GRAY}{ts}{Color.RESET} "
                  f"{Color.BOLD}#{self.captured_count:<5}{Color.RESET}")
        return (" ".join([header] + parts), proto_tag)

    def _tcp_flags(self, flags) -> str:
        """Color-code TCP flags."""
        s = str(flags)
        color = (Color.RED if "R" in s else
                 Color.YELLOW if "S" in s and "A" not in s else
                 Color.GREEN if "S" in s and "A" in s else
                 Color.CYAN if "P" in s else
                 Color.GRAY if "F" in s else Color.WHITE)
        return f"{color}[{s}]{Color.RESET}"

    def _flush_pcap(self) -> None:
        if not self.pcap_file or not self._pcap_buffer:
            return
        # Append mode: read existing, append new, rewrite
        # scapy's wrpcap is overwrite-only, so we keep our buffer in memory
        # and write everything at the end. For periodic flushing we use
        # a simple append-to-temp-and-merge strategy.
        # For simplicity (and since captures are usually short), we keep
        # everything in memory and write once at end.
        # The buffer is intentionally NOT cleared here so that final write
        # captures everything; for very long captures, switch to
        # PcapWriter(stream) instead.
        try:
            # Write the buffer in append mode if file exists, else create.
            from scapy.utils import PcapWriter
            append = os.path.exists(self.pcap_file) and self.captured_count > 1
            writer = PcapWriter(self.pcap_file, append=append, sync=True)
            for p in self._pcap_buffer:
                writer.write(p)
            writer.close()
            self._pcap_buffer.clear()
        except Exception as e:
            self.log.debug(f"PCAP flush error: {e}")

    @staticmethod
    def _list_interfaces() -> List[str]:
        try:
            from scapy.all import get_if_list
            return get_if_list()
        except Exception:
            return []

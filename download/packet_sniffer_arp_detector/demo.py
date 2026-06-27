"""
demo.py - Offline demo / self-test mode.

Lets the user exercise the sniffer and the ARP detector WITHOUT root
privileges, real network interfaces, or live traffic. We synthesize a
stream of scapy packets (TCP handshakes, DNS lookups, ARP replies, and
a scripted ARP-spoof attack) and feed them through the same code paths
that live capture uses.

This is great for:
  * Quickly verifying the install works.
  * Demonstrating what the tool looks like in action.
  * Running in CI / unit tests.
"""

from __future__ import annotations

import time
import random

from scapy.all import ARP, DNS, DNSQR, Ether, IP, TCP, UDP, Raw, RandMAC

from utils import Color, Logger
from arp_detector import ARPDetector
from sniffer import Sniffer


# A few canonical MACs used by the simulated network
GATEWAY_MAC   = "aa:bb:cc:dd:ee:01"
VICTIM_MAC    = "aa:bb:cc:dd:ee:02"
ATTACKER_MAC  = "de:ad:be:ef:00:01"

GATEWAY_IP    = "192.168.1.1"
VICTIM_IP     = "192.168.1.42"
ATTACKER_IP   = "192.168.1.99"
EXTERNAL_IP   = "93.184.216.34"  # example.com


def _make_arp_reply(src_ip: str, src_mac: str, dst_ip: str,
                    dst_mac: str = "ff:ff:ff:ff:ff:ff") -> Ether:
    return (
        Ether(src=src_mac, dst=dst_mac)
        / ARP(op=2, hwsrc=src_mac, psrc=src_ip,
              hwdst=dst_mac, pdst=dst_ip)
    )


def _make_arp_request(src_ip: str, src_mac: str, target_ip: str) -> Ether:
    return (
        Ether(src=src_mac, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=src_mac, psrc=src_ip, pdst=target_ip)
    )


def _make_tcp_packet(sport: int, dport: int, flags: str = "S") -> Ether:
    return (
        Ether(src=VICTIM_MAC, dst=GATEWAY_MAC)
        / IP(src=VICTIM_IP, dst=EXTERNAL_IP)
        / TCP(sport=sport, dport=dport, flags=flags, seq=1000)
    )


def _make_dns_query(qname: str) -> Ether:
    return (
        Ether(src=VICTIM_MAC, dst=GATEWAY_MAC)
        / IP(src=VICTIM_IP, dst="8.8.8.8")
        / UDP(sport=5353, dport=53)
        / DNS(id=random.randint(0, 65535), rd=1,
              qd=DNSQR(qname=qname))
    )


def _make_http_request(host: str, path: str) -> Ether:
    payload = (
        f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
        f"User-Agent: DemoSniffer/1.0\r\nAccept: */*\r\n\r\n"
    ).encode()
    return (
        Ether(src=VICTIM_MAC, dst=GATEWAY_MAC)
        / IP(src=VICTIM_IP, dst=EXTERNAL_IP)
        / TCP(sport=54321, dport=80, flags="PA", seq=2000, ack=1)
        / Raw(load=payload)
    )


def run_demo(verbose: bool = False, pcap_file: str | None = None,
             whitelist: dict | None = None) -> None:
    """Run a scripted, self-contained demo of the full toolchain."""
    log = Logger(logfile=None, verbose=verbose)
    log.info("Starting DEMO mode (no live capture, no root needed).")

    detector = ARPDetector(
        logger=log,
        whitelist=whitelist or {GATEWAY_IP: GATEWAY_MAC, VICTIM_IP: VICTIM_MAC},
        mac_ip_threshold=3,
        verify_with_arp=False,
    )
    sniffer = Sniffer(
        logger=log,
        interface=None,
        bpf_filter=None,
        count=0,
        pcap_file=pcap_file,
        detector=detector,
        show_payload=True,
        protocols={"arp", "tcp", "udp", "icmp", "dns", "dhcp", "other"},
    )

    # Build a scripted packet list ---------------------------------------
    packets: list = []

    # 1) Normal ARP chatter
    packets.append(("victim asking for gateway",
                    _make_arp_request(VICTIM_IP, VICTIM_MAC, GATEWAY_IP)))
    packets.append(("gateway replies",
                    _make_arp_reply(GATEWAY_IP, GATEWAY_MAC, VICTIM_IP, VICTIM_MAC)))
    packets.append(("victim asking for example.com DNS",
                    _make_dns_query("example.com")))

    # 2) Some TCP traffic
    packets.append(("TCP SYN to port 80",
                    _make_tcp_packet(54321, 80, "S")))
    packets.append(("TCP SYN-ACK",
                    _make_tcp_packet(80, 54321, "SA")))
    packets.append(("HTTP GET request",
                    _make_http_request("example.com", "/")))

    # 3) Attacker starts ARP poisoning the gateway
    packets.append(("ATTACKER claims to be gateway!",
                    _make_arp_reply(GATEWAY_IP, ATTACKER_MAC, VICTIM_IP, VICTIM_MAC)))
    packets.append(("ATTACKER claims to be victim too!",
                    _make_arp_reply(VICTIM_IP, ATTACKER_MAC, GATEWAY_IP, GATEWAY_MAC)))

    # 4) Attacker now answers for many IPs (gateway impersonation)
    for i in range(3, 8):
        packets.append((f"attacker also claims 192.168.1.{i}",
                        _make_arp_reply(f"192.168.1.{i}", ATTACKER_MAC,
                                        VICTIM_IP, VICTIM_MAC)))

    # 5) Gratuitous ARP announcement
    packets.append(("gratuitous ARP from attacker",
                    Ether(src=ATTACKER_MAC, dst="ff:ff:ff:ff:ff:ff")
                    / ARP(op=1, hwsrc=ATTACKER_MAC, psrc=ATTACKER_IP,
                          pdst=ATTACKER_IP)))

    # Feed them through the pipeline -------------------------------------
    log.info(f"Replaying {len(packets)} scripted packets through pipeline...")
    print()
    for desc, pkt in packets:
        log.debug(f"[demo] {desc}")
        sniffer.process_packet(pkt)
        time.sleep(0.05)  # tiny delay so timestamps feel real

    # Final summary ------------------------------------------------------
    sniffer.flush()  # ensure PCAP (if any) is written before we exit
    print()
    detector.print_summary()
    print()
    sniffer.print_stats()

    log.success("Demo complete. Re-run with --verbose for full debug output.")
    log.info("For real capture, use: sudo python3 main.py detect -i <iface>")

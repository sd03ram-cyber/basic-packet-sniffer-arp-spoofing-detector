#!/usr/bin/env python3
"""
main.py - CLI entry point for the Advanced Packet Sniffer + ARP Spoofing Detector.

Usage examples
--------------

  # 1. Offline demo (no root, no real traffic) - try this first!
  python3 main.py demo

  # 2. Sniff only (TCP/UDP/ARP/ICMP pretty-printed, saved to pcap)
  sudo python3 main.py sniff -i eth0 -o capture.pcap --count 50

  # 3. Detect ARP spoofing only
  sudo python3 main.py detect -i eth0 --whitelist whitelist.txt --verify

  # 4. Combined: sniff + detect (the full monty)
  sudo python3 main.py combined -i eth0 -o capture.pcap --logfile session.log

  # 5. List available interfaces
  python3 main.py list-ifaces

  # 6. Replay a saved pcap file through the detector
  python3 main.py replay capture.pcap --detect
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

# Make sibling modules importable when run as a script
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils import Color, Logger, banner, ethical_notice, confirm_continue
from arp_detector import ARPDetector
from sniffer import Sniffer


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="arp-sniffer",
        description="Advanced Packet Sniffer + ARP Spoofing Detector (Scapy)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=ethical_notice(),
    )

    sub = p.add_subparsers(dest="mode", required=True)

    # ---------- common args ----------
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-i", "--interface", default=None,
                        help="network interface (e.g. eth0). Default: scapy default.")
    common.add_argument("-f", "--filter", default=None,
                        help="BPF filter, e.g. 'tcp port 80'.")
    common.add_argument("-c", "--count", type=int, default=0,
                        help="number of packets to capture (0 = unlimited).")
    common.add_argument("-o", "--pcap", default=None,
                        help="save captured packets to this PCAP file.")
    common.add_argument("--logfile", default=None,
                        help="write log output to this file.")
    common.add_argument("-v", "--verbose", action="store_true",
                        help="enable debug logging.")
    common.add_argument("--no-payload", action="store_true",
                        help="hide payload hex preview.")
    common.add_argument("--yes", action="store_true",
                        help="skip ethical-notice confirmation prompt.")

    # ---------- sniff ----------
    sn = sub.add_parser("sniff", parents=[common],
                        help="capture & pretty-print packets (no ARP detection).")
    sn.add_argument("--protocols", default="arp,tcp,udp,icmp,dns,dhcp,other",
                    help="comma-separated protocols to display.")

    # ---------- detect ----------
    de = sub.add_parser("detect", parents=[common],
                        help="detect ARP spoofing only (still prints ARP traffic).")
    de.add_argument("--whitelist", default=None,
                    help="file with trusted 'IP MAC' pairs (one per line).")
    de.add_argument("--mac-ip-threshold", type=int, default=5,
                    help="alert when one MAC answers for >= N IPs (0=off, default 5).")
    de.add_argument("--verify", action="store_true",
                    help="send ARP who-has to verify suspicious bindings (needs root).")

    # ---------- combined ----------
    co = sub.add_parser("combined", parents=[common],
                        help="sniff + detect ARP spoofing in one go.")
    co.add_argument("--whitelist", default=None,
                    help="file with trusted 'IP MAC' pairs (one per line).")
    co.add_argument("--mac-ip-threshold", type=int, default=5,
                    help="alert when one MAC answers for >= N IPs (default 5).")
    co.add_argument("--verify", action="store_true",
                    help="send ARP who-has to verify suspicious bindings (needs root).")
    co.add_argument("--protocols", default="arp,tcp,udp,icmp,dns,dhcp,other",
                    help="comma-separated protocols to display.")
    co.add_argument("--json-state", default=None,
                    help="write final detector state as JSON to this file.")

    # ---------- demo ----------
    dm = sub.add_parser("demo",
                        help="run an offline scripted demo (no root needed).")
    dm.add_argument("-v", "--verbose", action="store_true",
                    help="enable debug logging.")
    dm.add_argument("-o", "--pcap", default=None,
                    help="save scripted packets to this PCAP file.")

    # ---------- list-ifaces ----------
    sub.add_parser("list-ifaces", help="list available network interfaces.")

    # ---------- replay ----------
    rp = sub.add_parser("replay",
                        help="replay a saved PCAP file (optionally through detector).")
    rp.add_argument("pcap", help="path to .pcap/.pcapng file.")
    rp.add_argument("--detect", action="store_true",
                    help="also run the ARP detector on the replayed packets.")
    rp.add_argument("-v", "--verbose", action="store_true")
    rp.add_argument("--json-state", default=None,
                    help="write final detector state as JSON to this file.")

    return p


# --------------------------------------------------------------------------- #
# Whitelist loading
# --------------------------------------------------------------------------- #
def load_whitelist(path: str | None) -> dict:
    """Parse a 'IP MAC' whitelist file. Lines starting with # are ignored."""
    if not path:
        return {}
    if not os.path.exists(path):
        raise FileNotFoundError(f"Whitelist file not found: {path}")
    out = {}
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.replace(",", " ").split()
            if len(parts) < 2:
                print(f"{Color.YELLOW}[!] whitelist:{lineno}: bad line: {line!r}{Color.RESET}")
                continue
            ip, mac = parts[0], parts[1]
            out[ip] = mac
    return out


# --------------------------------------------------------------------------- #
# Mode implementations
# --------------------------------------------------------------------------- #
def mode_demo(args) -> int:
    from demo import run_demo
    run_demo(verbose=args.verbose, pcap_file=args.pcap)
    return 0


def mode_list_ifaces(_) -> int:
    try:
        from scapy.all import get_if_list, get_if_addr, conf
        ifaces = get_if_list()
        print(f"{Color.BOLD}Available interfaces:{Color.RESET}")
        for ifc in ifaces:
            try:
                ip = get_if_addr(ifc)
            except Exception:
                ip = "?"
            print(f"  {Color.CYAN}{ifc:<20}{Color.RESET}  ip={ip}")
        if not ifaces:
            print(f"{Color.YELLOW}No interfaces found.{Color.RESET}")
    except Exception as e:
        print(f"{Color.RED}Error listing interfaces: {e}{Color.RESET}")
        return 1
    return 0


def mode_sniff(args) -> int:
    log = Logger(logfile=args.logfile, verbose=args.verbose)
    protocols = set(p.strip().lower() for p in args.protocols.split(","))
    sniffer = Sniffer(
        logger=log,
        interface=args.interface,
        bpf_filter=args.filter,
        count=args.count,
        pcap_file=args.pcap,
        detector=None,
        show_payload=not args.no_payload,
        protocols=protocols,
    )
    sniffer.run()
    return 0


def _make_detector(args, log: Logger) -> ARPDetector:
    whitelist = load_whitelist(args.whitelist) if hasattr(args, "whitelist") else {}
    return ARPDetector(
        logger=log,
        whitelist=whitelist,
        mac_ip_threshold=args.mac_ip_threshold,
        verify_with_arp=args.verify,
    )


def mode_detect(args) -> int:
    log = Logger(logfile=args.logfile, verbose=args.verbose)
    detector = _make_detector(args, log)
    sniffer = Sniffer(
        logger=log,
        interface=args.interface,
        bpf_filter=args.filter or "arp",   # detect mode defaults to ARP-only filter
        count=args.count,
        pcap_file=args.pcap,
        detector=detector,
        show_payload=not args.no_payload,
        protocols={"arp"},
    )
    sniffer.run()
    print()
    detector.print_summary()
    return 0


def mode_combined(args) -> int:
    log = Logger(logfile=args.logfile, verbose=args.verbose)
    detector = _make_detector(args, log)
    protocols = set(p.strip().lower() for p in args.protocols.split(","))
    sniffer = Sniffer(
        logger=log,
        interface=args.interface,
        bpf_filter=args.filter,
        count=args.count,
        pcap_file=args.pcap,
        detector=detector,
        show_payload=not args.no_payload,
        protocols=protocols,
    )
    sniffer.run()
    print()
    detector.print_summary()
    print()
    sniffer.print_stats()

    if args.json_state:
        try:
            with open(args.json_state, "w", encoding="utf-8") as f:
                json.dump(detector.get_state_snapshot(), f, indent=2)
            log.success(f"Wrote detector state JSON -> {args.json_state}")
        except Exception as e:
            log.error(f"Could not write JSON state: {e}")
    return 0


def mode_replay(args) -> int:
    from scapy.all import rdpcap
    log = Logger(logfile=None, verbose=args.verbose)
    if not os.path.exists(args.pcap):
        log.error(f"File not found: {args.pcap}")
        return 1
    log.info(f"Replaying {args.pcap} ...")
    try:
        pkts = rdpcap(args.pcap)
    except Exception as e:
        log.error(f"Could not read pcap: {e}")
        return 1
    log.info(f"Loaded {len(pkts)} packets.")

    detector = ARPDetector(logger=log) if args.detect else None
    sniffer = Sniffer(
        logger=log, interface=None, bpf_filter=None, count=0,
        pcap_file=None, detector=detector,
        show_payload=True, protocols={"arp", "tcp", "udp", "icmp", "dns", "dhcp", "other"},
    )
    for p in pkts:
        sniffer.process_packet(p)

    print()
    sniffer.print_stats()
    if detector:
        print()
        detector.print_summary()
        if args.json_state:
            with open(args.json_state, "w", encoding="utf-8") as f:
                json.dump(detector.get_state_snapshot(), f, indent=2)
            log.success(f"Wrote detector state JSON -> {args.json_state}")
    return 0


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def main(argv=None) -> int:
    args = build_parser().parse_args(argv)

    print(banner())
    print(ethical_notice())

    # Demo and list-ifaces never need confirmation
    if args.mode in ("demo", "list-ifaces", "replay"):
        return {
            "demo":         mode_demo,
            "list-ifaces":  mode_list_ifaces,
            "replay":       mode_replay,
        }[args.mode](args)

    # Live capture modes - require explicit consent
    if not args.yes:
        if not confirm_continue():
            print(f"{Color.YELLOW}Aborted by user.{Color.RESET}")
            return 130

    return {
        "sniff":     mode_sniff,
        "detect":    mode_detect,
        "combined":  mode_combined,
    }[args.mode](args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(f"\n{Color.YELLOW}Interrupted.{Color.RESET}")
        sys.exit(130)

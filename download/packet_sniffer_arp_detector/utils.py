"""
utils.py - Helper functions for the Advanced Packet Sniffer + ARP Spoofing Detector.

Provides:
  * Color-coded console output (ANSI)
  * Timestamped file + console logging
  * Common formatting helpers (MAC, IP, bytes)
  * A small offline MAC-vendor lookup table
  * Banner / ethical-notice printer

This module is intentionally dependency-light so it can be imported
even when scapy is not installed (e.g. for `--help` or demo mode).
"""

from __future__ import annotations

import os
import sys
import time
import socket
import struct
import logging
from datetime import datetime
from typing import Optional, Tuple


# --------------------------------------------------------------------------- #
# ANSI color codes
# --------------------------------------------------------------------------- #
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"


# --------------------------------------------------------------------------- #
# MAC vendor OUI lookup (intentionally tiny - just for friendly display)
# --------------------------------------------------------------------------- #
_OUI_TABLE = {
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "08:00:27": "VirtualBox",
    "00:1B:21": "Intel",
    "F0:18:98": "Dell",
    "00:24:E8": "Dell",
    "3C:5A:B4": "Google",
    "DC:A6:32": "Raspberry Pi",
    "B8:27:EB": "Raspberry Pi",
    "00:1A:11": "Google",
    "AC:DE:48": "Private",
    "AA:BB:CC": "Locally Administered",
}


def lookup_vendor(mac: Optional[str]) -> str:
    """Return a friendly vendor name for the OUI prefix, or 'Unknown'."""
    if not mac or len(mac) < 8:
        return "Unknown"
    prefix = mac[:8].upper()
    return _OUI_TABLE.get(prefix, "Unknown")


def format_mac(mac: Optional[str]) -> str:
    """Normalize MAC to AA:BB:CC:DD:EE:FF form."""
    if not mac:
        return "??:??:??:??:??:??"
    clean = mac.replace("-", ":").replace(".", ":").upper()
    parts = clean.split(":")
    if len(parts) != 6:
        return mac
    return ":".join(p.zfill(2) for p in parts)


def is_multicast_mac(mac: Optional[str]) -> bool:
    """Return True if MAC is multicast/broadcast."""
    if not mac:
        return False
    try:
        first_byte = int(mac.split(":")[0], 16)
    except (ValueError, IndexError):
        return False
    return bool(first_byte & 0x01)


# --------------------------------------------------------------------------- #
# Logging
# --------------------------------------------------------------------------- #
class Logger:
    """A small wrapper around logging that adds colored console output."""

    def __init__(self, logfile: Optional[str] = None, verbose: bool = False):
        self.verbose = verbose
        self.logger = logging.getLogger("arp_sniffer")
        self.logger.setLevel(logging.DEBUG if verbose else logging.INFO)
        # Avoid duplicate handlers if Logger is created twice
        if not self.logger.handlers:
            self.logger.addHandler(logging.NullHandler())

        if logfile:
            fh = logging.FileHandler(logfile, encoding="utf-8")
            fh.setLevel(logging.DEBUG)
            fh.setFormatter(logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            ))
            self.logger.addHandler(fh)

    def _console(self, msg: str, color: str = ""):
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"{Color.GRAY}{ts}{Color.RESET} {color}{msg}{Color.RESET}",
              flush=True)

    def info(self, msg: str, *, console: bool = True):
        self.logger.info(msg)
        if console:
            self._console(msg, Color.CYAN)

    def warn(self, msg: str):
        self.logger.warning(msg)
        self._console(msg, Color.YELLOW)

    def error(self, msg: str):
        self.logger.error(msg)
        self._console(msg, Color.RED)

    def alert(self, msg: str):
        # logger.warning so it persists to file at WARN+ level
        self.logger.warning(f"[ALERT] {msg}")
        self._console(msg, Color.BOLD + Color.RED)

    def success(self, msg: str):
        self.logger.info(msg)
        self._console(msg, Color.GREEN)

    def debug(self, msg: str):
        self.logger.debug(msg)
        if self.verbose:
            self._console(msg, Color.GRAY)


# --------------------------------------------------------------------------- #
# Misc helpers
# --------------------------------------------------------------------------- #
def human_size(num_bytes: int) -> str:
    """Convert a byte count into a human-readable string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    elif num_bytes < 1024 ** 2:
        return f"{num_bytes/1024:.1f} KB"
    elif num_bytes < 1024 ** 3:
        return f"{num_bytes/1024**2:.2f} MB"
    return f"{num_bytes/1024**3:.2f} GB"


def proto_name(number: int) -> str:
    """Map an IP protocol number to a friendly name."""
    return {
        1:  "ICMP",
        2:  "IGMP",
        6:  "TCP",
        17: "UDP",
        41: "IPv6",
        47: "GRE",
        50: "ESP",
        51: "AH",
        58: "ICMPv6",
        89: "OSPF",
        132: "SCTP",
    }.get(number, f"PROTO-{number}")


def port_service(port: int, proto: str = "tcp") -> str:
    """Attempt to resolve a port number to a service name."""
    try:
        name = socket.getservbyport(port, proto)
        return name
    except (OSError, OverflowError):
        return ""


def banner() -> str:
    return f"""{Color.CYAN}{Color.BOLD}
+-----------------------------------------------------------+
|  Advanced Packet Sniffer + ARP Spoofing Detector           |
|  Powered by Scapy                                          |
+-----------------------------------------------------------+
{Color.RESET}"""


def ethical_notice() -> str:
    return f"""{Color.YELLOW}
[!] ETHICAL NOTICE
    Run this tool ONLY on networks you own or have explicit
    written permission to monitor. Packet capture and ARP
    probing may be illegal or violate acceptable-use policies
    in many environments. Always obtain permission first.
{Color.RESET}"""


def confirm_continue(prompt: str = "Continue? [y/N] ") -> bool:
    """Ask the user to confirm; returns True only on y/yes."""
    try:
        ans = input(f"{Color.BOLD}{prompt}{Color.RESET}").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return ans in ("y", "yes")


def safe_int(value, default: int = 0) -> int:
    """Cast to int, returning default on failure."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default

"""
ARP Spoofing Detector
----------------------
Monitors the local ARP table (IP -> MAC address mappings) in real time.

Why this matters: on a healthy network, one IP address should always map
to the same MAC address. If an attacker performs ARP spoofing (a classic
man-in-the-middle attack), a known IP will suddenly start resolving to a
DIFFERENT MAC address. This tool watches for exactly that.

Works on Linux by reading /proc/net/arp (no root needed to just watch).
"""

import re
import time
import logging
import argparse
from pathlib import Path

LOG_FILE = Path("arp_alerts.log")

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger("arp_monitor")

ARP_TABLE_PATH = Path("/proc/net/arp")
MAC_RE = re.compile(r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
NULL_MAC = "00:00:00:00:00:00"


def read_arp_table(path: Path = ARP_TABLE_PATH) -> dict:
    """
    Parses /proc/net/arp and returns a dict of {ip: mac}.
    Incomplete entries (mac 00:00:00:00:00:00) are skipped.

    Raises FileNotFoundError if not run on Linux / path doesn't exist.
    """
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found. This tool reads the Linux ARP table "
            "and only works on Linux (or WSL)."
        )

    entries = {}
    with path.open("r") as f:
        lines = f.readlines()[1:]  # first line is the header, skip it

    for line in lines:
        parts = line.split()
        if len(parts) < 4:
            continue
        ip, hw_addr = parts[0], parts[3]
        if MAC_RE.match(hw_addr) and hw_addr != NULL_MAC:
            entries[ip] = hw_addr.lower()

    return entries


class ArpMonitor:
    """Keeps track of known IP->MAC pairs and raises alerts on change."""

    def __init__(self, interval: int = 5, arp_path: Path = ARP_TABLE_PATH):
        self.interval = interval
        self.arp_path = arp_path
        self.known_hosts = {}   # ip -> mac
        self.alert_count = 0

    def scan_once(self) -> dict:
        """Does a single ARP table read and compares it to known state."""
        current = read_arp_table(self.arp_path)

        for ip, mac in current.items():
            if ip in self.known_hosts:
                if self.known_hosts[ip] != mac:
                    self.alert_count += 1
                    logger.warning(
                        "POSSIBLE ARP SPOOFING: %s changed MAC from %s to %s",
                        ip, self.known_hosts[ip], mac,
                    )
                    self.known_hosts[ip] = mac
            else:
                self.known_hosts[ip] = mac
                logger.info("New host discovered: %s -> %s", ip, mac)

        return current

    def run(self):
        """Loops forever, scanning every `interval` seconds, until Ctrl+C."""
        logger.info(
            "Starting ARP monitor (interval=%ss). Press Ctrl+C to stop.",
            self.interval,
        )
        try:
            while True:
                self.scan_once()
                time.sleep(self.interval)
        except KeyboardInterrupt:
            logger.info(
                "ARP monitor stopped by user. Total alerts raised: %d",
                self.alert_count,
            )


def main():
    parser = argparse.ArgumentParser(description="ARP Spoofing Detector")
    parser.add_argument(
        "-i", "--interval", type=int, default=5,
        help="Scan interval in seconds (default: 5)",
    )
    args = parser.parse_args()
    ArpMonitor(interval=args.interval).run()


if __name__ == "__main__":
    main()

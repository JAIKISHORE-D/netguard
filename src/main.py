"""
NetGuard CLI
------------
Single entry point combining:
  1. arp_monitor  - real-time ARP spoofing detection
  2. iptables_manager - firewall rule management

Usage examples:
    python3 main.py monitor
    python3 main.py monitor --interval 10
    python3 main.py firewall list
    python3 main.py firewall block 192.168.1.50
    python3 main.py firewall unblock 192.168.1.50
    python3 main.py firewall delete INPUT 3
"""

import argparse
import sys

from arp_monitor import ArpMonitor
from iptables_manager import (
    list_rules,
    block_ip,
    unblock_ip,
    delete_rule,
    IptablesError,
)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="netguard",
        description="ARP Spoofing Detector + IPTables Rule Manager",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    monitor_p = sub.add_parser("monitor", help="Watch the ARP table for spoofing")
    monitor_p.add_argument("-i", "--interval", type=int, default=5)

    fw_p = sub.add_parser("firewall", help="Manage iptables rules")
    fw_sub = fw_p.add_subparsers(dest="fw_command", required=True)

    list_p = fw_sub.add_parser("list")
    list_p.add_argument("--chain", default=None)

    block_p = fw_sub.add_parser("block")
    block_p.add_argument("ip")
    block_p.add_argument("--chain", default="INPUT")

    unblock_p = fw_sub.add_parser("unblock")
    unblock_p.add_argument("ip")
    unblock_p.add_argument("--chain", default="INPUT")

    delete_p = fw_sub.add_parser("delete")
    delete_p.add_argument("chain")
    delete_p.add_argument("line_number", type=int)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "monitor":
        ArpMonitor(interval=args.interval).run()

    elif args.command == "firewall":
        try:
            if args.fw_command == "list":
                print(list_rules(args.chain))
            elif args.fw_command == "block":
                print(block_ip(args.ip, args.chain))
            elif args.fw_command == "unblock":
                print(unblock_ip(args.ip, args.chain))
            elif args.fw_command == "delete":
                print(delete_rule(args.chain, args.line_number))
        except IptablesError as e:
            print(f"Error: {e}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()

"""
IPTables Rule Manager
----------------------
A simple, safe CLI wrapper around the Linux `iptables` command.

Lets you:
  - list current firewall rules
  - block / unblock a single IP address (e.g. one flagged by arp_monitor.py)
  - add a custom rule
  - delete a rule by its line number

Needs root privileges to actually change rules (run with sudo),
because iptables modifies the kernel's firewall.
"""

import subprocess
import shutil
import sys
import argparse


class IptablesError(RuntimeError):
    """Raised whenever an iptables command can't be run or fails."""
    pass


def _check_iptables_available():
    if shutil.which("iptables") is None:
        raise IptablesError(
            "iptables command not found. Install it with: sudo apt install iptables"
        )


def _run(cmd):
    """Runs a command (as a list of args) and returns its stdout."""
    _check_iptables_available()
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return result.stdout
    except subprocess.CalledProcessError as e:
        raise IptablesError(
            f"Command failed: {' '.join(cmd)}\n{e.stderr.strip()}"
        ) from e
    except FileNotFoundError as e:
        raise IptablesError("iptables not installed or not in PATH") from e


def list_rules(chain: str = None) -> str:
    """Returns all current rules (optionally for a single chain)."""
    cmd = ["sudo", "iptables", "-L", "-n", "-v", "--line-numbers"]
    if chain:
        cmd.append(chain)
    return _run(cmd)


def block_ip(ip: str, chain: str = "INPUT") -> str:
    """Adds a DROP rule for all traffic coming from `ip`."""
    cmd = ["sudo", "iptables", "-A", chain, "-s", ip, "-j", "DROP"]
    _run(cmd)
    return f"Blocked {ip} on chain {chain}"


def unblock_ip(ip: str, chain: str = "INPUT") -> str:
    """Removes the DROP rule for `ip` (must match how it was added)."""
    cmd = ["sudo", "iptables", "-D", chain, "-s", ip, "-j", "DROP"]
    _run(cmd)
    return f"Unblocked {ip} on chain {chain}"


def add_rule(chain: str, rule_args: list) -> str:
    """
    Adds a custom rule. rule_args is a list of raw iptables args, e.g.
    ["-p", "tcp", "--dport", "22", "-j", "DROP"]
    """
    cmd = ["sudo", "iptables", "-A", chain] + rule_args
    _run(cmd)
    return f"Rule added to {chain}: {' '.join(rule_args)}"


def delete_rule(chain: str, line_number: int) -> str:
    """Deletes a rule by its line number (see `list_rules` output)."""
    cmd = ["sudo", "iptables", "-D", chain, str(line_number)]
    _run(cmd)
    return f"Deleted rule #{line_number} from {chain}"


def build_parser():
    parser = argparse.ArgumentParser(description="IPTables Rule Manager")
    sub = parser.add_subparsers(dest="command", required=True)

    list_p = sub.add_parser("list", help="List current rules")
    list_p.add_argument("--chain", default=None)

    block_p = sub.add_parser("block", help="Block an IP address")
    block_p.add_argument("ip")
    block_p.add_argument("--chain", default="INPUT")

    unblock_p = sub.add_parser("unblock", help="Unblock an IP address")
    unblock_p.add_argument("ip")
    unblock_p.add_argument("--chain", default="INPUT")

    delete_p = sub.add_parser("delete", help="Delete a rule by line number")
    delete_p.add_argument("chain")
    delete_p.add_argument("line_number", type=int)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    try:
        if args.command == "list":
            print(list_rules(args.chain))
        elif args.command == "block":
            print(block_ip(args.ip, args.chain))
        elif args.command == "unblock":
            print(unblock_ip(args.ip, args.chain))
        elif args.command == "delete":
            print(delete_rule(args.chain, args.line_number))
    except IptablesError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()

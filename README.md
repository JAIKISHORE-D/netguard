# NetGuard — ARP Spoofing Detector + IPTables Rule Manager

A lightweight Linux security tool built for network engineers and sysadmins. It has two parts that work together:

1. **ARP Spoofing Detector** — watches your ARP table (`/proc/net/arp`) in real time and raises an alert the instant a known IP address suddenly maps to a different MAC address (the classic signature of an ARP spoofing / man-in-the-middle attack).
2. **IPTables Rule Manager** — a simple CLI to view, add, and remove `iptables` firewall rules, so you can immediately block an attacker's IP the moment it's flagged.

Built with pure Python (standard library only — no external dependencies to install) and Bash-friendly CLI conventions.

## Why this project

ARP spoofing is one of the most common local-network attacks (used to intercept traffic, hijack sessions, or set up man-in-the-middle attacks) and is rarely covered by beginner security projects. This tool demonstrates:
- Understanding of the ARP protocol and how spoofing attacks work
- Practical Linux system administration (`/proc` filesystem, `iptables`)
- Writing production-style Python: logging, error handling, CLI design, and unit tests

## How it works

```
┌─────────────────┐        detects MAC change        ┌──────────────────────┐
│   arp_monitor    │ ───────────────────────────────► │   You (the operator) │
│  (watches ARP    │                                    │  decide to block IP  │
│   table)         │                                    └──────────┬───────────┘
└─────────────────┘                                               │
                                                                    ▼
                                                        ┌──────────────────────┐
                                                        │  iptables_manager     │
                                                        │  (blocks the IP via   │
                                                        │   iptables DROP rule) │
                                                        └──────────────────────┘
```

## Requirements

- Linux (or WSL on Windows) — the tool reads `/proc/net/arp`, which only exists on Linux
- Python 3.8 or newer
- `iptables` installed (usually pre-installed on most Linux distros; install with `sudo apt install iptables` if missing)
- `sudo` / root access (only needed for the firewall commands — watching the ARP table does NOT need root)

No third-party Python packages are required to run the tool. `pytest` is only needed if you want to run the test suite.

## Installation

```bash
git clone https://github.com/<your-username>/netguard.git
cd netguard
python3 -m venv venv          # optional but recommended
source venv/bin/activate
pip install -r requirements.txt   # only installs pytest, for running tests
```

## Usage

All commands are run from inside the `src/` folder (or adjust the path accordingly).

### 1. Start the ARP spoofing monitor

```bash
cd src
python3 main.py monitor
```

Optional: change the scan interval (default is 5 seconds):

```bash
python3 main.py monitor --interval 10
```

Every new host discovered and every MAC change is logged to both the terminal and `arp_alerts.log`. Press `Ctrl+C` to stop.

Example output:
```
2026-07-08 16:37:17 [INFO] New host discovered: 192.168.1.10 -> aa:bb:cc:dd:ee:ff
2026-07-08 16:40:02 [WARNING] POSSIBLE ARP SPOOFING: 192.168.1.10 changed MAC from aa:bb:cc:dd:ee:ff to 11:22:33:44:55:66
```

### 2. Manage the firewall

List current rules:
```bash
sudo python3 main.py firewall list
```

Block a suspicious IP (e.g. one flagged by the monitor above):
```bash
sudo python3 main.py firewall block 192.168.1.10
```

Unblock it later:
```bash
sudo python3 main.py firewall unblock 192.168.1.10
```

Delete a specific rule by its line number (get the number from `firewall list`):
```bash
sudo python3 main.py firewall delete INPUT 3
```

## Running the tests

The project has a full unit test suite that mocks both the ARP table file and `iptables` calls, so tests are safe to run anywhere — they never touch your real firewall.

```bash
python3 -m unittest discover -s tests -v
```

## Project structure

```
netguard/
├── src/
│   ├── arp_monitor.py       # ARP table reading + spoofing detection logic
│   ├── iptables_manager.py  # iptables wrapper (list/block/unblock/delete)
│   └── main.py              # combined CLI entry point
├── tests/
│   ├── test_arp_monitor.py
│   └── test_iptables_manager.py
├── requirements.txt
├── LICENSE
├── .gitignore
└── README.md
```

## Limitations / honest notes

- ARP spoofing detection here is based on **change detection**, not deep packet inspection — it's a solid, real technique but a determined attacker with static ARP entries beforehand could pre-poison before you start watching. A future improvement would be active probing (sending ARP requests to verify responses).
- `iptables` rules added by this tool are not persisted across reboots by default — combine with `iptables-persistent` or `netfilter-persistent` if you want rules to survive a restart.
- This is a defensive tool for monitoring and responding to attacks on networks you own or are authorized to administer.

## License

MIT — see [LICENSE](LICENSE).

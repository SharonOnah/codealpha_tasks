#!/usr/bin/env python3
"""
CodeAlpha Task 4 - Intrusion response script

Watches Suricata's alert log (fast.log). When it sees a port scan alert, it blocks
the attacker's IP address with the firewall (iptables). The block is removed
automatically after a set time so you cannot lock yourself out.

Usage (needs root):
    sudo python3 responder.py                 # block for 60 seconds
    sudo python3 responder.py --block-time 120
    sudo python3 responder.py --dry-run       # only print, do not block

Press Ctrl+C to stop. Any active blocks are removed on exit.
Only use this on machines and networks you own.
"""

import argparse
import re
import subprocess
import time
from datetime import datetime

LOG_FILE = "/var/log/suricata/fast.log"
RESPONSE_LOG = "responses.log"

# Alerts that should trigger a block
TRIGGERS = ["Possible port scan", "ET SCAN"]

# Addresses that must never be blocked (this machine, the VMware gateway and DHCP server)
WHITELIST = {"127.0.0.1", "192.168.220.130", "192.168.220.2", "192.168.220.254"}

# Matches e.g. "{TCP} 192.168.220.1:18029 -> 192.168.220.130:406"
ALERT_PATTERN = re.compile(r"\{(\w+)\}\s+(\d+\.\d+\.\d+\.\d+)(?::\d+)?\s+->\s+(\d+\.\d+\.\d+\.\d+)")

blocked = {}  # ip -> time it was blocked


def log(message):
    """Print a message and save it to responses.log."""
    line = f"[{datetime.now().strftime('%H:%M:%S')}] {message}"
    print(line, flush=True)
    with open(RESPONSE_LOG, "a") as f:
        f.write(line + "\n")


def block_ip(ip, dry_run):
    if not dry_run:
        subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"], check=False)
    blocked[ip] = time.time()
    log(f"BLOCKED {ip} (port scan detected)" + (" [dry run]" if dry_run else ""))


def unblock_ip(ip, dry_run):
    if not dry_run:
        subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=False)
    blocked.pop(ip, None)
    log(f"UNBLOCKED {ip}" + (" [dry run]" if dry_run else ""))


def check_line(line, dry_run):
    """Look at one alert line and block the source if it is a scan."""
    if not any(trigger in line for trigger in TRIGGERS):
        return
    match = ALERT_PATTERN.search(line)
    if not match:
        return
    attacker = match.group(2)
    if attacker in WHITELIST or attacker in blocked:
        return
    block_ip(attacker, dry_run)


def main():
    parser = argparse.ArgumentParser(description="Block attackers when Suricata detects a scan")
    parser.add_argument("--block-time", type=int, default=60, help="seconds to keep an IP blocked")
    parser.add_argument("--dry-run", action="store_true", help="print actions without changing the firewall")
    args = parser.parse_args()

    log(f"Watching {LOG_FILE} (block time: {args.block_time}s). Press Ctrl+C to stop.")

    try:
        with open(LOG_FILE) as f:
            f.seek(0, 2)  # start at the end so old alerts are ignored
            while True:
                line = f.readline()
                if line:
                    check_line(line, args.dry_run)
                else:
                    time.sleep(0.5)
                # remove blocks that have expired
                for ip, since in list(blocked.items()):
                    if time.time() - since >= args.block_time:
                        unblock_ip(ip, args.dry_run)
    except KeyboardInterrupt:
        print()
        for ip in list(blocked):
            unblock_ip(ip, args.dry_run)
        log("Stopped.")


if __name__ == "__main__":
    main()

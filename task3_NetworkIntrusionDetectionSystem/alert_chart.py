#!/usr/bin/env python3
"""
CodeAlpha Task 4 - Alert chart

Reads Suricata's alert log (fast.log) and draws two charts:
  1. How many alerts of each type were raised
  2. How many alerts happened per minute (shows when the attack took place)
It also prints the attackers that triggered the most alerts.

Usage:
    python3 alert_chart.py                      # reads /var/log/suricata/fast.log
    python3 alert_chart.py -l fast.log -o chart.png
"""

import argparse
import re
from collections import Counter
from datetime import datetime

import matplotlib
matplotlib.use("Agg")  # draw to a file, no window needed
import matplotlib.pyplot as plt

# Example line:
# 12/20/2026-16:07:14.606344  [**] [1:1000002:1] Possible port scan [**] ... {TCP} 192.168.220.1:18029 -> 192.168.220.130:406
LINE = re.compile(
    r"^(\d\d/\d\d/\d{4}-\d\d:\d\d:\d\d)\.\d+\s+\[\*\*\]\s+\[[\d:]+\]\s+(.*?)\s+\[\*\*\].*?\{\w+\}\s+(\d+\.\d+\.\d+\.\d+)"
)


def read_alerts(path):
    alerts = []
    with open(path, errors="ignore") as f:
        for line in f:
            m = LINE.match(line)
            if m:
                when = datetime.strptime(m.group(1), "%m/%d/%Y-%H:%M:%S")
                alerts.append((when, m.group(2), m.group(3)))
    return alerts


def main():
    parser = argparse.ArgumentParser(description="Chart Suricata alerts")
    parser.add_argument("-l", "--log", default="/var/log/suricata/fast.log", help="path to fast.log")
    parser.add_argument("-o", "--output", default="alerts_chart.png", help="image file to create")
    args = parser.parse_args()

    alerts = read_alerts(args.log)
    if not alerts:
        print("No alerts found in", args.log)
        return

    by_type = Counter(a[1] for a in alerts)
    by_minute = Counter(a[0].strftime("%H:%M") for a in alerts)
    by_source = Counter(a[2] for a in alerts)

    fig, (left, right) = plt.subplots(1, 2, figsize=(13, 5))

    types = by_type.most_common(6)[::-1]
    left.barh([t[0][:35] for t in types], [t[1] for t in types], color="#FF6B35")
    left.set_title("Alerts by type")
    left.set_xlabel("Number of alerts")

    minutes = sorted(by_minute)
    right.bar(minutes, [by_minute[m] for m in minutes], color="#1E9E66")
    right.set_title("Alerts per minute")
    right.set_xlabel("Time (HH:MM)")
    right.set_ylabel("Number of alerts")
    right.tick_params(axis="x", rotation=45)

    fig.suptitle(f"Suricata alerts: {len(alerts)} total", fontsize=14, fontweight="bold")
    fig.tight_layout()
    fig.savefig(args.output, dpi=150)

    print(f"Total alerts: {len(alerts)}")
    print("Top sources:")
    for ip, count in by_source.most_common(5):
        print(f"  {ip}: {count}")
    print("Chart saved to", args.output)


if __name__ == "__main__":
    main()

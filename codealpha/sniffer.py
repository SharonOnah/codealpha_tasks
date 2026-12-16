#!/usr/bin/env python3
"""
CodeAlpha Task 1 - Basic Network Sniffer
Captures packets and shows source/destination IPs, protocol, ports and a payload preview.

Usage (needs root to capture):
    sudo python3 sniffer.py                 # 50 packets on the default interface
    sudo python3 sniffer.py -i eth0 -c 100  # choose interface and packet count
    sudo python3 sniffer.py -f "tcp port 80" -o capture.pcap

Only capture traffic on networks you own or are allowed to monitor.
"""

import argparse
from collections import Counter
from datetime import datetime

from scapy.all import ICMP, IP, TCP, UDP, Raw, sniff, wrpcap

protocol_counts = Counter()
captured_packets = []


def payload_preview(packet, length=60):
    """Return the first bytes of the payload as readable text (non-printable bytes become '.')."""
    if packet.haslayer(Raw):
        data = bytes(packet[Raw].load)[:length]
        return "".join(chr(b) if 32 <= b < 127 else "." for b in data)
    return ""


def process_packet(packet):
    """Called by scapy for every captured packet."""
    captured_packets.append(packet)

    if not packet.haslayer(IP):
        protocol_counts["Non-IP"] += 1
        return

    ip = packet[IP]
    sport = dport = None

    if packet.haslayer(TCP):
        proto = "TCP"
        sport, dport = packet[TCP].sport, packet[TCP].dport
    elif packet.haslayer(UDP):
        proto = "UDP"
        sport, dport = packet[UDP].sport, packet[UDP].dport
    elif packet.haslayer(ICMP):
        proto = "ICMP"
    else:
        proto = f"IP/{ip.proto}"

    protocol_counts[proto] += 1

    src = f"{ip.src}:{sport}" if sport is not None else ip.src
    dst = f"{ip.dst}:{dport}" if dport is not None else ip.dst
    time = datetime.now().strftime("%H:%M:%S")

    print(f"[{time}] {proto:<5} {src:<22} -> {dst:<22} len={len(packet)}")

    preview = payload_preview(packet)
    if preview:
        print(f"           payload: {preview}")


def main():
    parser = argparse.ArgumentParser(description="Basic network sniffer (CodeAlpha Task 1)")
    parser.add_argument("-i", "--interface", help="interface to sniff on, e.g. eth0")
    parser.add_argument("-c", "--count", type=int, default=50, help="packets to capture (0 = until Ctrl+C)")
    parser.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 80" or "icmp"')
    parser.add_argument("-o", "--output", help="save the capture to a .pcap file for Wireshark")
    args = parser.parse_args()

    print(f"Sniffing on {args.interface or 'default interface'} "
          f"(filter: {args.filter or 'none'}). Press Ctrl+C to stop.\n")

    sniff(iface=args.interface, count=args.count, filter=args.filter,
          prn=process_packet, store=False)

    print("\n--- Capture summary ---")
    print(f"Total packets: {len(captured_packets)}")
    for proto, count in protocol_counts.most_common():
        print(f"  {proto:<6} {count}")

    if args.output:
        wrpcap(args.output, captured_packets)
        print(f"Saved capture to {args.output}")


if __name__ == "__main__":
    main()

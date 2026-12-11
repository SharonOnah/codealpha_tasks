# CodeAlpha Task 1: Basic Network Sniffer

A Python program that captures live network packets and shows who is talking to whom: source and destination IP addresses, ports, protocol, packet size and a short preview of the payload.

Built during my Cyber Security Internship at CodeAlpha.

## What it does

- Captures packets from a network interface using **Scapy**
- Identifies the protocol of each packet (TCP, UDP, ICMP)
- Prints source and destination IPs and ports
- Shows a readable preview of the payload where there is one
- Supports filters, e.g. only ICMP or only web traffic
- Prints a summary of how many packets of each protocol were seen
- Can save the capture as a `.pcap` file to open in Wireshark

## Requirements

- Linux (tested on Kali Linux in VMware)
- Python 3
- Scapy (`sudo apt install python3-scapy`)
- Root privileges, since capturing packets needs them

## How to run

```bash
# capture 30 packets on the default interface
sudo python3 sniffer.py -c 30

# choose an interface and save the capture for Wireshark
sudo python3 sniffer.py -i eth0 -c 40 -o capture.pcap

# capture only ping traffic
sudo python3 sniffer.py -f "icmp"
```

| Option | Meaning |
|--------|---------|
| `-i` | Network interface to listen on (e.g. `eth0`) |
| `-c` | Number of packets to capture (`0` = until Ctrl+C) |
| `-f` | Filter, e.g. `"icmp"` or `"tcp port 80"` |
| `-o` | Save the capture to a `.pcap` file |

## Test and results

I ran the sniffer while generating traffic with `ping 8.8.8.8` and `curl http://example.com`, saved the capture, and checked it in Wireshark. The capture shows:

1. **ICMP** – ping requests from my machine and replies from 8.8.8.8
2. **DNS** – my machine looking up the IP address of example.com
3. **TCP three-way handshake** – SYN, SYN-ACK, ACK before the connection opens
4. **HTTP** – a `GET / HTTP/1.1` request, readable in plain text

Earlier captures also showed HTTPS traffic on port 443, where the payload is unreadable because it is encrypted.

### Sniffer output
![Sniffer output](images/sniffer-output.png)

### Capture in Wireshark
![Wireshark capture](images/wireshark-capture.png)

## What I learned

- Data travels as small packets, each with a source, a destination and a payload
- How common protocols look on the wire: ICMP, DNS, TCP, UDP, HTTP, DHCP and NTP
- How a TCP connection is set up with the three-way handshake
- Plain HTTP can be read by anyone capturing the traffic, while HTTPS cannot

## Note

Only capture traffic on networks you own or have permission to monitor.

# CodeAlpha Task 4: Network Intrusion Detection System

A small intrusion detection setup built with Suricata on Kali Linux. It detects pings and port scans, automatically blocks the attacker, and charts the alerts.

Built during my Cyber Security Internship at CodeAlpha.

**Video walkthrough:** [add your LinkedIn post link here]

## How it works

1. Suricata watches the network traffic on Kali, using my own rules plus the standard Emerging Threats rules
2. A second machine (Ubuntu) attacks Kali with a ping and an Nmap port scan
3. Suricata writes each alert to `fast.log`
4. `responder.py` reads the alerts and blocks the attacker's IP address with the firewall for 60 seconds
5. `alert_chart.py` draws charts of the alerts

## Files

| File | Description |
|------|-------------|
| `local.rules` | My two detection rules: one for pings, one for port scans |
| `responder.py` | Blocks the attacker automatically when a scan is detected |
| `alert_chart.py` | Draws charts of alerts by type and per minute |
| `images/` | Screenshots of the results |

## Run it

On the machine being protected (Kali):

```bash
sudo apt install -y suricata python3-matplotlib
sudo suricata-update
sudo suricata -c /etc/suricata/suricata.yaml -S local.rules -i eth0 -k none
```

In a second terminal, start the responder:

```bash
sudo python3 responder.py
```

From another machine, attack it (replace the address with your Kali address):

```bash
sudo nmap -sS -p 1-1000 192.168.220.130
```

Afterwards, draw the charts:

```bash
sudo python3 alert_chart.py
```

Change `eth0` to your network interface, and update the `WHITELIST` addresses in `responder.py` to match your network.

## Results

**Attacker blocked, then unblocked automatically**

![Responder output](images/responder-block.png)

**The attacker's view: port scan, ping blocked (100% loss), then ping working again once the block expired**

![Attacker view](images/attacker-ubuntu.png)

**Port scan alerts in Suricata**

![Suricata alerts](images/alerts.png)

**Alert charts**

![Alert charts](images/alerts-chart.png)

## Note

Only run scans and blocking on machines and networks you own or have permission to test.

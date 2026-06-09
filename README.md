# Basic Network Sniffer

**CodeAlpha Cybersecurity Internship — Task 1**  
**Author:** Kripa SB

---

## What is a Network Sniffer?

A network sniffer (also called a **packet analyzer**) is a tool that captures and analyzes data packets traveling across a computer network. Think of it as a security camera for your internet traffic — it lets you see exactly what data is being sent and received.

### Key Concepts

| Concept | Explanation |
|---------|-------------|
| **IP Address** | A unique address for every device on the internet (e.g., `192.168.1.1`) |
| **Packet** | A small chunk of data sent across the network |
| **Protocol** | The rules used to send data (TCP, UDP, HTTP, DNS) |
| **Port** | Identifies which application receives the data (80=HTTP, 443=HTTPS, 53=DNS) |
| **TCP** | Reliable protocol — ensures data arrives correctly (used for web browsing) |
| **UDP** | Fast protocol — no delivery guarantee (used for streaming, gaming) |
| **DNS** | Translates domain names (google.com) to IP addresses |
| **ICMP** | Network diagnostic protocol (used by the `ping` command) |

---

## Prerequisites

### Software Required

1. **Python 3.6+** — [Download Python](https://www.python.org/downloads/)
2. **Npcap** (Windows only) — [Download Npcap](https://npcap.com/)
   - During installation, check "Install in WinPcap API-compatible mode"
3. **pip** — Python's package manager (comes with Python)

### Install Dependencies

```bash
pip install -r requirements.txt
```

Or install scapy directly:

```bash
pip install scapy
```

---

## How to Run

> **Important:** This tool requires **Administrator/Root privileges** because capturing raw network packets is a privileged operation.

### Windows
1. Right-click on **Command Prompt** or **PowerShell** → **Run as Administrator**
2. Navigate to this folder
3. Run:

```bash
python network_sniffer.py
```

### Linux / Mac
```bash
sudo python3 network_sniffer.py
```

---

## Usage & Options

```
python network_sniffer.py [OPTIONS]

Options:
  -c, --count N        Capture N packets (default: unlimited)
  -f, --filter EXPR    BPF filter expression
  -i, --interface IF   Network interface to capture on
  -h, --help           Show help message
```

### Examples

```bash
# Capture 50 packets
python network_sniffer.py -c 50

# Capture only HTTP traffic
python network_sniffer.py -f "tcp port 80"

# Capture only DNS traffic
python network_sniffer.py -f "udp port 53"

# Capture only ICMP (ping) traffic
python network_sniffer.py -f "icmp"

# Capture on a specific interface
python network_sniffer.py -i "Wi-Fi"

# Combine options
python network_sniffer.py -c 100 -f "tcp" -i "Wi-Fi"
```

---

## Sample Output

```
  ================================================================
            BASIC NETWORK SNIFFER v1.0
            CodeAlpha Cybersecurity Internship
            Author: Kripa SB
  ================================================================

  TIME         PROTO  | SOURCE             DESTINATION     |       SIZE
  ======================================================================
  14:23:01.234 TCP    |  192.168.1.100  -> 142.250.80.46   |  1024 bytes  :443 -> :52341
  14:23:01.235 DNS    |  192.168.1.100  -> 8.8.8.8         |    72 bytes  :53 -> :41923
             -> DNS Query: www.google.com
  14:23:01.301 HTTP   |  192.168.1.100  -> 93.184.216.34   |   512 bytes  :80 -> :49152
             -> HTTP: GET /index.html HTTP/1.1 (example.com)
```

---

## Features

- **Live Packet Capture** — Captures packets in real-time
- **Protocol Detection** — Identifies TCP, UDP, ICMP, DNS, HTTP, HTTPS, ARP
- **Color-Coded Output** — Different colors for each protocol
- **DNS Query Logging** — Shows which domains are being looked up
- **HTTP Request Logging** — Shows web requests (method, path, host)
- **TCP Flag Analysis** — Detects SYN, ACK, FIN, RST flags
- **ARP Monitoring** — Shows ARP requests and replies
- **Payload Preview** — Shows first 100 bytes of packet data
- **Traffic Summary** — Comprehensive statistics when stopped
- **BPF Filters** — Filter specific types of traffic
- **Beginner-Friendly** — Extensive comments explaining every concept

---

## Learning Resources

- [Scapy Documentation](https://scapy.readthedocs.io/)
- [TCP/IP Explained Simply](https://www.cloudflare.com/learning/network-layer/what-is-a-packet/)
- [What is DNS?](https://www.cloudflare.com/learning/dns/what-is-dns/)
- [Network Protocols Explained](https://www.comptia.org/content/guides/what-is-a-network-protocol)

---

## Legal Disclaimer

This tool is built for **educational purposes only** as part of the CodeAlpha cybersecurity internship. Only capture network traffic on networks you own or have explicit permission to monitor. Unauthorized packet capturing may violate local laws.

---

**Built by Kripa SB | CodeAlpha Cybersecurity Internship**



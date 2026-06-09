#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════╗
║           BASIC NETWORK SNIFFER - CodeAlpha Task            ║
║                    Author: Kripa SB                         ║
║           Cybersecurity Internship @ CodeAlpha               ║
╚══════════════════════════════════════════════════════════════╝

What is a Network Sniffer?
--------------------------
A network sniffer (also called a packet analyzer) is a tool that captures
data packets traveling across a network. Think of it like a security camera
for your internet traffic — it lets you see what data is being sent and
received by your computer.

Why is this useful?
- Network troubleshooting (finding why your internet is slow)
- Security monitoring (detecting suspicious traffic)
- Learning how the internet works at a fundamental level

Key Concepts:
- IP Address: A unique address for every device on the internet (like a home address)
- Packet: A small chunk of data sent across the network (like a letter)
- Protocol: The "language" or rules used to send data (TCP, UDP, HTTP, DNS, etc.)
- Port: A number identifying which application should receive the data
  (Port 80 = HTTP/Web, Port 443 = HTTPS/Secure Web, Port 53 = DNS)

Requirements:
- Python 3.6+
- scapy library (pip install scapy)
- Administrator/Root privileges (needed to capture raw network packets)
- Npcap (Windows) or libpcap (Linux/Mac)
"""

# ============================================================================
# IMPORTS
# ============================================================================

import sys
import argparse
import time
from datetime import datetime
from collections import defaultdict

import os
import tempfile
import pathlib

# Fix: scapy caches a 'services.pickle' file in ~/.cache/scapy/ which may
# have been created by an admin session. If we can't access it, redirect
# scapy's cache to a temp directory by renaming the problematic folder.
_scapy_cache = pathlib.Path.home() / '.cache' / 'scapy'
try:
    if _scapy_cache.exists():
        # Test if we can actually read the cache
        list(_scapy_cache.iterdir())
except PermissionError:
    # Can't access it — monkey-patch pathlib.Path.exists so scapy doesn't crash
    _orig_exists = pathlib.Path.exists
    def _safe_exists(self, *args, **kwargs):
        try:
            return _orig_exists(self, *args, **kwargs)
        except PermissionError:
            return False
    pathlib.Path.exists = _safe_exists

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, ARP, Raw, Ether, conf
    # Suppress scapy warnings for cleaner output
    import logging
    logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
except ImportError:
    print("\n[ERROR] scapy is not installed!")
    print("Install it by running: pip install scapy")
    print("\nOn Windows, you also need Npcap: https://npcap.com/")
    sys.exit(1)


# ============================================================================
# TERMINAL COLORS (ANSI Escape Codes)
# ============================================================================
# These special codes change text color in the terminal
# They make our output much easier to read by color-coding different info

class Colors:
    """ANSI color codes for terminal output."""
    HEADER    = '\033[95m'  # Magenta - for headers
    BLUE      = '\033[94m'  # Blue - for TCP packets
    CYAN      = '\033[96m'  # Cyan - for UDP packets
    GREEN     = '\033[92m'  # Green - for success/DNS
    YELLOW    = '\033[93m'  # Yellow - for warnings/ICMP
    RED       = '\033[91m'  # Red - for errors/important
    WHITE     = '\033[97m'  # White - for general text
    GRAY      = '\033[90m'  # Gray - for less important info
    BOLD      = '\033[1m'   # Bold text
    UNDERLINE = '\033[4m'   # Underlined text
    RESET     = '\033[0m'   # Reset to default color


# ============================================================================
# PACKET STATISTICS TRACKER
# ============================================================================
# This class keeps count of everything we capture, so we can show a summary

class PacketStats:
    """
    Tracks statistics about captured packets.
    
    Statistics help us understand the overall pattern of network traffic:
    - Which protocols are most common?
    - Which IP addresses are communicating?
    - How much data is flowing?
    """
    
    def __init__(self):
        self.total_packets = 0           # Total number of packets captured
        self.total_bytes = 0             # Total data size captured
        self.protocol_count = defaultdict(int)  # Count per protocol {TCP: 45, UDP: 12, ...}
        self.source_ips = defaultdict(int)       # Count per source IP
        self.dest_ips = defaultdict(int)          # Count per destination IP
        self.dns_queries = []            # List of DNS domains queried
        self.http_requests = []          # List of HTTP requests seen
        self.start_time = time.time()    # When we started capturing
    
    def update(self, protocol, src_ip, dst_ip, size):
        """Update statistics with a new packet."""
        self.total_packets += 1
        self.total_bytes += size
        self.protocol_count[protocol] += 1
        self.source_ips[src_ip] += 1
        self.dest_ips[dst_ip] += 1
    
    def add_dns_query(self, domain):
        """Record a DNS query."""
        self.dns_queries.append(domain)
    
    def add_http_request(self, request):
        """Record an HTTP request."""
        self.http_requests.append(request)
    
    def get_duration(self):
        """Get how long we've been capturing."""
        return time.time() - self.start_time


# ============================================================================
# GLOBAL STATS INSTANCE
# ============================================================================

stats = PacketStats()


# ============================================================================
# PROTOCOL IDENTIFICATION
# ============================================================================

def get_protocol_name(packet):
    """
    Determine what protocol a packet is using.
    
    Network Protocol Quick Guide:
    ─────────────────────────────
    TCP (Transmission Control Protocol):
        - Reliable, ordered delivery (like certified mail)
        - Used for: Web browsing (HTTP/HTTPS), email, file transfers
        - Has a 3-way handshake: SYN → SYN-ACK → ACK
    
    UDP (User Datagram Protocol):
        - Fast but no guarantee of delivery (like regular mail)
        - Used for: Video streaming, online gaming, DNS lookups
        - No handshake — just send and hope it arrives!
    
    ICMP (Internet Control Message Protocol):
        - Used for network diagnostics
        - The 'ping' command uses ICMP
        - Helps report errors like "destination unreachable"
    
    DNS (Domain Name System):
        - Translates domain names to IP addresses
        - Example: google.com → 142.250.80.46
        - Like a phone book for the internet
    
    ARP (Address Resolution Protocol):
        - Maps IP addresses to physical (MAC) addresses
        - Works on your local network only
        - Like asking "who has this IP address?"
    
    HTTP (HyperText Transfer Protocol):
        - The foundation of web browsing
        - Carries web pages, images, videos, etc.
        - GET = request a page, POST = send data
    """
    
    # Check from most specific to least specific
    if packet.haslayer(DNS):
        return "DNS"
    elif packet.haslayer(TCP):
        # Check for HTTP (port 80) or HTTPS (port 443)
        tcp_layer = packet[TCP]
        if tcp_layer.dport == 80 or tcp_layer.sport == 80:
            return "HTTP"
        elif tcp_layer.dport == 443 or tcp_layer.sport == 443:
            return "HTTPS"
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    elif packet.haslayer(ARP):
        return "ARP"
    else:
        return "OTHER"


def get_protocol_color(protocol):
    """Return the appropriate color for each protocol."""
    color_map = {
        "TCP":   Colors.BLUE,
        "UDP":   Colors.CYAN,
        "ICMP":  Colors.YELLOW,
        "DNS":   Colors.GREEN,
        "HTTP":  Colors.RED,
        "HTTPS": Colors.HEADER,
        "ARP":   Colors.WHITE,
        "OTHER": Colors.GRAY,
    }
    return color_map.get(protocol, Colors.GRAY)


# ============================================================================
# PACKET PROCESSING — THE CORE OF OUR SNIFFER
# ============================================================================

def process_packet(packet):
    """
    This function is called EVERY TIME a packet is captured.
    
    It extracts useful information from the packet and displays it.
    Think of it like opening each letter (packet) that passes through
    and reading the envelope (headers) and contents (payload).
    
    Packet Structure (simplified):
    ┌──────────────────────────────────────┐
    │  Ethernet Header (MAC addresses)     │  ← Layer 2 (Data Link)
    ├──────────────────────────────────────┤
    │  IP Header (IP addresses)            │  ← Layer 3 (Network)
    ├──────────────────────────────────────┤
    │  TCP/UDP Header (Ports)              │  ← Layer 4 (Transport)
    ├──────────────────────────────────────┤
    │  Payload (Actual Data)               │  ← Layer 7 (Application)
    └──────────────────────────────────────┘
    """
    
    try:
        # Get the current timestamp
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        
        # Determine the protocol
        protocol = get_protocol_name(packet)
        color = get_protocol_color(protocol)
        
        # ── Extract IP Layer Information ──
        # The IP layer contains source and destination addresses
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = ip_layer.src      # Where the packet came FROM
            dst_ip = ip_layer.dst      # Where the packet is GOING TO
            size = len(packet)          # Size of the entire packet in bytes
            ttl = ip_layer.ttl          # Time To Live (max number of hops)
        elif packet.haslayer(ARP):
            # ARP packets don't have a standard IP layer
            arp_layer = packet[ARP]
            src_ip = arp_layer.psrc
            dst_ip = arp_layer.pdst
            size = len(packet)
            ttl = "N/A"
        else:
            # Unknown packet type — skip it
            return
        
        # ── Extract Port Information ──
        # Ports tell us WHICH APPLICATION on the computer should get this data
        src_port = ""
        dst_port = ""
        
        if packet.haslayer(TCP):
            src_port = packet[TCP].sport   # Source port (sender's application)
            dst_port = packet[TCP].dport   # Destination port (receiver's application)
            flags = packet[TCP].flags      # TCP flags (SYN, ACK, FIN, etc.)
        elif packet.haslayer(UDP):
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            flags = ""
        else:
            flags = ""
        
        # ── Update Statistics ──
        stats.update(protocol, src_ip, dst_ip, size)
        
        # ── Build the Display Line ──
        # Format: [TIME] PROTOCOL | SOURCE → DESTINATION | SIZE | EXTRA INFO
        
        # Port info string
        port_info = ""
        if src_port and dst_port:
            port_info = f":{src_port} -> :{dst_port}"
        
        # Print the main packet line
        print(f"  {Colors.GRAY}{timestamp}{Colors.RESET} "
              f"{color}{Colors.BOLD}{protocol:6s}{Colors.RESET} | "
              f"{Colors.WHITE}{src_ip:>15s}{Colors.RESET} -> "
              f"{Colors.WHITE}{dst_ip:<15s}{Colors.RESET} | "
              f"{Colors.GRAY}{size:>5d} bytes{Colors.RESET}"
              f"  {Colors.GRAY}{port_info}{Colors.RESET}")
        
        # ── Special Protocol Details ──
        
        # DNS: Show what domain is being looked up
        # When you type "google.com" in your browser, a DNS query is sent first
        # to find out the IP address of google.com
        if packet.haslayer(DNSQR) and packet.haslayer(DNS):
            dns_layer = packet[DNS]
            if dns_layer.qr == 0:  # qr=0 means it's a QUERY (not a response)
                queried_domain = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                print(f"           {Colors.GREEN}  -> DNS Query: {queried_domain}{Colors.RESET}")
                stats.add_dns_query(queried_domain)
        
        # HTTP: Show the request method and path
        # HTTP is the protocol used for browsing websites
        if packet.haslayer(Raw) and protocol == "HTTP":
            try:
                payload = packet[Raw].load.decode('utf-8', errors='ignore')
                # HTTP requests start with GET, POST, PUT, DELETE, etc.
                if any(payload.startswith(method) for method in 
                       ['GET', 'POST', 'PUT', 'DELETE', 'HEAD', 'OPTIONS', 'PATCH']):
                    # Extract the first line (e.g., "GET /index.html HTTP/1.1")
                    first_line = payload.split('\r\n')[0]
                    # Try to find the Host header
                    host = ""
                    for line in payload.split('\r\n'):
                        if line.lower().startswith('host:'):
                            host = line.split(':', 1)[1].strip()
                            break
                    print(f"           {Colors.RED}  -> HTTP: {first_line}"
                          f"{f' ({host})' if host else ''}{Colors.RESET}")
                    stats.add_http_request(f"{first_line} -> {host}")
            except Exception:
                pass
        
        # TCP Flags: Show connection state
        # TCP uses flags to manage connections:
        #   SYN = "I want to start a connection"
        #   ACK = "I acknowledge your message"
        #   FIN = "I want to close the connection"
        #   RST = "Something went wrong, reset!"
        if packet.haslayer(TCP) and flags:
            flag_str = str(flags)
            if 'S' in flag_str and 'A' not in flag_str:
                print(f"           {Colors.YELLOW}  -> TCP SYN (Connection request){Colors.RESET}")
            elif 'S' in flag_str and 'A' in flag_str:
                print(f"           {Colors.YELLOW}  -> TCP SYN-ACK (Connection accepted){Colors.RESET}")
            elif 'F' in flag_str:
                print(f"           {Colors.YELLOW}  -> TCP FIN (Connection closing){Colors.RESET}")
            elif 'R' in flag_str:
                print(f"           {Colors.RED}  -> TCP RST (Connection reset!){Colors.RESET}")
        
        # ARP: Show what's happening
        if packet.haslayer(ARP):
            arp = packet[ARP]
            if arp.op == 1:  # ARP Request
                print(f"           {Colors.WHITE}  -> ARP: Who has {arp.pdst}? Tell {arp.psrc}{Colors.RESET}")
            elif arp.op == 2:  # ARP Reply
                print(f"           {Colors.WHITE}  -> ARP: {arp.psrc} is at {arp.hwsrc}{Colors.RESET}")
        
        # ── Payload Preview ──
        # Show the first 100 bytes of actual data (if any)
        if packet.haslayer(Raw) and protocol != "HTTP":  # Already showed HTTP above
            raw_data = packet[Raw].load
            # Try to decode as text, otherwise show hex
            try:
                preview = raw_data[:100].decode('utf-8', errors='replace')
                # Clean up non-printable characters
                preview = ''.join(c if c.isprintable() or c == ' ' else '.' for c in preview)
                if preview.strip():
                    print(f"           {Colors.GRAY}  -> Data: {preview[:80]}{'...' if len(preview) > 80 else ''}{Colors.RESET}")
            except Exception:
                # Show as hex if we can't decode
                hex_preview = raw_data[:50].hex()
                print(f"           {Colors.GRAY}  -> Hex: {hex_preview}{'...' if len(raw_data) > 50 else ''}{Colors.RESET}")
    
    except Exception as e:
        # Silently skip packets we can't process
        # In a real tool, you might want to log these errors
        pass


# ============================================================================
# SUMMARY REPORT
# ============================================================================

def print_summary():
    """
    Print a beautiful summary of all captured traffic.
    This runs when the user presses Ctrl+C to stop the sniffer.
    """
    
    duration = stats.get_duration()
    
    print(f"\n\n{Colors.BOLD}{Colors.HEADER}")
    print("  ================================================================")
    print("                       CAPTURE SUMMARY                            ")
    print("  ================================================================")
    print(f"{Colors.RESET}")
    
    # General stats
    print(f"  {Colors.BOLD}  General Statistics{Colors.RESET}")
    print(f"  {'=' * 50}")
    print(f"  Total Packets Captured : {Colors.GREEN}{stats.total_packets}{Colors.RESET}")
    print(f"  Total Data Size        : {Colors.GREEN}{stats.total_bytes:,} bytes ({stats.total_bytes / 1024:.1f} KB){Colors.RESET}")
    print(f"  Capture Duration       : {Colors.GREEN}{duration:.1f} seconds{Colors.RESET}")
    print(f"  Packets/Second         : {Colors.GREEN}{stats.total_packets / max(duration, 1):.1f}{Colors.RESET}")
    print(f"  Unique Source IPs      : {Colors.GREEN}{len(stats.source_ips)}{Colors.RESET}")
    print(f"  Unique Dest IPs        : {Colors.GREEN}{len(stats.dest_ips)}{Colors.RESET}")
    
    # Protocol breakdown
    if stats.protocol_count:
        print(f"\n  {Colors.BOLD}  Protocol Breakdown{Colors.RESET}")
        print(f"  {'=' * 50}")
        # Sort by count (most common first)
        sorted_protocols = sorted(stats.protocol_count.items(), key=lambda x: x[1], reverse=True)
        for proto, count in sorted_protocols:
            percentage = (count / stats.total_packets) * 100
            bar_length = int(percentage / 3)  # Scale bar to fit terminal
            bar = '#' * bar_length
            color = get_protocol_color(proto)
            print(f"  {color}{proto:8s}{Colors.RESET} | {count:5d} ({percentage:5.1f}%) {color}{bar}{Colors.RESET}")
    
    # Top talkers (most active IPs)
    if stats.source_ips:
        print(f"\n  {Colors.BOLD}  Top Source IPs{Colors.RESET}")
        print(f"  {'=' * 50}")
        top_sources = sorted(stats.source_ips.items(), key=lambda x: x[1], reverse=True)[:5]
        for ip, count in top_sources:
            print(f"  {Colors.WHITE}{ip:>15s}{Colors.RESET} -> {count} packets")
    
    if stats.dest_ips:
        print(f"\n  {Colors.BOLD}  Top Destination IPs{Colors.RESET}")
        print(f"  {'=' * 50}")
        top_dests = sorted(stats.dest_ips.items(), key=lambda x: x[1], reverse=True)[:5]
        for ip, count in top_dests:
            print(f"  {Colors.WHITE}{ip:>15s}{Colors.RESET} -> {count} packets")
    
    # DNS queries
    if stats.dns_queries:
        print(f"\n  {Colors.BOLD}  DNS Queries (Domains Looked Up){Colors.RESET}")
        print(f"  {'=' * 50}")
        # Show unique domains
        unique_domains = list(dict.fromkeys(stats.dns_queries))  # Preserve order, remove dupes
        for domain in unique_domains[:15]:  # Show max 15
            print(f"  {Colors.GREEN}  * {domain}{Colors.RESET}")
        if len(unique_domains) > 15:
            print(f"  {Colors.GRAY}  ... and {len(unique_domains) - 15} more{Colors.RESET}")
    
    # HTTP requests
    if stats.http_requests:
        print(f"\n  {Colors.BOLD}  HTTP Requests{Colors.RESET}")
        print(f"  {'=' * 50}")
        for req in stats.http_requests[:10]:
            print(f"  {Colors.RED}  * {req}{Colors.RESET}")
    
    print(f"\n  {Colors.GRAY}{'=' * 50}{Colors.RESET}")
    print(f"  {Colors.GRAY}Capture ended at {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
    print()


# ============================================================================
# MAIN FUNCTION
# ============================================================================

def main():
    """
    Entry point of the Network Sniffer.
    Parses command-line arguments and starts packet capture.
    """
    
    # ── Parse Command Line Arguments ──
    # argparse makes it easy to create command-line tools
    parser = argparse.ArgumentParser(
        description="Basic Network Sniffer - CodeAlpha Cybersecurity Internship",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python network_sniffer.py                    # Capture indefinitely
  python network_sniffer.py -c 50              # Capture 50 packets
  python network_sniffer.py -f "tcp port 80"   # Only HTTP traffic
  python network_sniffer.py -f "udp port 53"   # Only DNS traffic
  python network_sniffer.py -f "icmp"           # Only ping/ICMP
  python network_sniffer.py -i "Wi-Fi"          # Specific interface
"""
    )
    parser.add_argument('-c', '--count', type=int, default=0,
                        help='Number of packets to capture (0 = unlimited, default: 0)')
    parser.add_argument('-f', '--filter', type=str, default='',
                        help='BPF filter expression (e.g., "tcp port 80", "udp", "icmp")')
    parser.add_argument('-i', '--interface', type=str, default=None,
                        help='Network interface to sniff on (e.g., "Wi-Fi", "eth0")')
    
    args = parser.parse_args()
    
    # ── Print Banner ──
    print(f"{Colors.HEADER}{Colors.BOLD}")
    print("  ================================================================")
    print("                                                                  ")
    print("            BASIC NETWORK SNIFFER v1.0                            ")
    print("            CodeAlpha Cybersecurity Internship                     ")
    print("            Author: Kripa SB                                      ")
    print("                                                                  ")
    print("  ================================================================")
    print(f"{Colors.RESET}")
    
    # ── Display Configuration ──
    print(f"  {Colors.BOLD}Configuration:{Colors.RESET}")
    print(f"  {'=' * 50}")
    
    # Show which interface we're using
    iface = args.interface if args.interface else "Default (all interfaces)"
    print(f"  Interface      : {Colors.CYAN}{iface}{Colors.RESET}")
    
    # Show packet count limit
    count_str = str(args.count) if args.count > 0 else "Unlimited (Ctrl+C to stop)"
    print(f"  Packet Count   : {Colors.CYAN}{count_str}{Colors.RESET}")
    
    # Show filter if set
    filter_str = args.filter if args.filter else "None (capturing all traffic)"
    print(f"  Filter         : {Colors.CYAN}{filter_str}{Colors.RESET}")
    
    print(f"  Started at     : {Colors.CYAN}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.RESET}")
    print(f"  {'=' * 50}")
    
    print(f"\n  {Colors.YELLOW}Press Ctrl+C to stop capturing and see summary{Colors.RESET}\n")
    
    # ── Column Headers ──
    print(f"  {Colors.BOLD}{Colors.UNDERLINE}"
          f"{'TIME':12s} {'PROTO':6s} | {'SOURCE':>15s}    {'DESTINATION':<15s} | {'SIZE':>10s}"
          f"{Colors.RESET}")
    print(f"  {'=' * 70}")
    
    # ── Start Sniffing! ──
    # This is where the magic happens. scapy's sniff() function:
    #   - Captures raw packets from the network interface
    #   - Calls our process_packet() function for EACH packet
    #   - Runs until we press Ctrl+C or reach the packet count
    #
    # Parameters:
    #   prn      = callback function to process each packet
    #   count    = number of packets to capture (0 = unlimited)
    #   store    = False means don't keep packets in memory (saves RAM)
    #   filter   = BPF filter to capture only specific traffic
    #   iface    = which network interface to listen on
    
    # Build sniff keyword arguments
    sniff_kwargs = {
        'prn': process_packet,
        'count': args.count if args.count > 0 else 0,
        'store': False,
    }
    if args.filter:
        sniff_kwargs['filter'] = args.filter
    if args.interface:
        sniff_kwargs['iface'] = args.interface

    try:
        sniff(**sniff_kwargs)
    except (RuntimeError, OSError) as e:
        err_msg = str(e).lower()
        if "winpcap" in err_msg or "npcap" in err_msg or "libpcap" in err_msg or "layer 2" in err_msg:
            # Npcap/WinPcap not installed — fall back to Layer 3 capture
            print(f"  {Colors.YELLOW}[!] Npcap not found. Falling back to Layer 3 capture...{Colors.RESET}")
            print(f"  {Colors.GRAY}    (Layer 2 features like ARP won't be available){Colors.RESET}\n")
            try:
                # Use Layer 3 socket which works without Npcap
                l3_socket = conf.L3socket()
                sniff(
                    opened_socket=l3_socket,
                    prn=process_packet,
                    count=sniff_kwargs['count'],
                    store=False,
                )
            except Exception as e2:
                print(f"\n  {Colors.RED}{Colors.BOLD}ERROR: {e2}{Colors.RESET}")
                sys.exit(1)
        else:
            print(f"\n  {Colors.RED}{Colors.BOLD}ERROR: {e}{Colors.RESET}")
            sys.exit(1)
    except PermissionError:
        print(f"\n  {Colors.RED}{Colors.BOLD}ERROR: Permission Denied!{Colors.RESET}")
        print(f"  {Colors.RED}You need Administrator/Root privileges to capture packets.{Colors.RESET}")
        print(f"  {Colors.YELLOW}")
        print(f"  On Windows: Right-click your terminal -> 'Run as Administrator'")
        print(f"  On Linux:   sudo python3 network_sniffer.py")
        print(f"  On Mac:     sudo python3 network_sniffer.py")
        print(f"  {Colors.RESET}")
        sys.exit(1)
    except KeyboardInterrupt:
        # User pressed Ctrl+C — show the summary
        pass
    
    # ── Print Summary ──
    print_summary()
    print(f"  {Colors.GREEN}{Colors.BOLD}Sniffer stopped successfully. Happy learning!{Colors.RESET}\n")


# ============================================================================
# ENTRY POINT
# ============================================================================
# This is the standard Python idiom to run the main function
# when the script is executed directly (not imported as a module)

if __name__ == "__main__":
    main()



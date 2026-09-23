"""
sniffer.py
Core packet capture module for the Live Threat-Hunting Engine.

Responsibility: capture raw packets off the wire and normalize each one into
a plain dict that downstream detectors can consume without needing to know
anything about Scapy's layer objects.

Run standalone to sanity-check capture before wiring in detection logic:
    sudo python3 sniffer.py <interface>
"""

import sys
import time
from scapy.all import sniff, IP, TCP, UDP, DNS, DNSQR, Raw


def parse_packet(pkt):
    """
    Convert a raw Scapy packet into a normalized dict.
    Returns None for packets we don't care about (non-IP traffic, etc).
    """
    if not pkt.haslayer(IP):
        return None

    info = {
        "timestamp": time.time(),
        "src_ip": pkt[IP].src,
        "dst_ip": pkt[IP].dst,
        "proto": None,
        "src_port": None,
        "dst_port": None,
        "tcp_flags": None,
        "payload": None,
        "dns_query": None,
    }

    if pkt.haslayer(TCP):
        info["proto"] = "TCP"
        info["src_port"] = pkt[TCP].sport
        info["dst_port"] = pkt[TCP].dport
        # flags as a string, e.g. 'S' for SYN, 'SA' for SYN-ACK, 'A' for ACK
        info["tcp_flags"] = str(pkt[TCP].flags)

    elif pkt.haslayer(UDP):
        info["proto"] = "UDP"
        info["src_port"] = pkt[UDP].sport
        info["dst_port"] = pkt[UDP].dport

    # Grab DNS query name if present (used later for exfil detection)
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        try:
            info["dns_query"] = pkt[DNSQR].qname.decode(errors="ignore")
        except Exception:
            pass

    # Grab raw payload bytes if present (used later for credential sniffing)
    if pkt.haslayer(Raw):
        try:
            info["payload"] = bytes(pkt[Raw].load)
        except Exception:
            pass

    return info


def handle_packet(pkt):
    """Callback fired per-packet by Scapy's sniff(). For now: just print."""
    info = parse_packet(pkt)
    if info is None:
        return

    line = f"[{info['proto'] or '?'}] {info['src_ip']}"
    if info["src_port"]:
        line += f":{info['src_port']}"
    line += f" -> {info['dst_ip']}"
    if info["dst_port"]:
        line += f":{info['dst_port']}"
    if info["tcp_flags"]:
        line += f" flags={info['tcp_flags']}"
    if info["dns_query"]:
        line += f" dns_query={info['dns_query']}"

    print(line)


def start_sniffer(iface, packet_callback=handle_packet):
    """
    Start capturing on the given interface. Blocks forever until Ctrl+C.
    packet_callback lets the detection engine (next step) plug in its own
    handler instead of the default print-only one.
    """
    print(f"[*] Starting capture on interface: {iface}")
    print("[*] Press Ctrl+C to stop.\n")
    sniff(iface=iface, prn=packet_callback, store=False)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: sudo python3 {sys.argv[0]} <interface>")
        sys.exit(1)

    interface = sys.argv[1]
    start_sniffer(interface)

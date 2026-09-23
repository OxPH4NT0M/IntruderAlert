"""
engine.py
Full pipeline for the Live Threat-Hunting & Automated Mitigation Engine:
sniffer -> detector -> responder (pfctl block + Discord alert).

Must be run as root (needed for both raw packet capture and pfctl).

Usage:
    sudo python3 engine.py <interface>
"""

import sys
from sniffer import parse_packet, start_sniffer
from detector import ThreatDetector
from responder import ResponseEngine
from logger import setup_logger

log = setup_logger()
detector = ThreatDetector()
responder = ResponseEngine()


def handle_packet(pkt):
    info = parse_packet(pkt)
    if info is None:
        return

    alerts = detector.process(info)
    for alert in alerts:
        responder.handle_alert(alert)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print(f"Usage: sudo python3 {sys.argv[0]} <interface>")
        sys.exit(1)

    log.info("=" * 60)
    log.info("Live Threat-Hunting & Automated Mitigation Engine starting up")
    log.info(f"Interface: {sys.argv[1]}")
    log.info("=" * 60)
    start_sniffer(sys.argv[1], packet_callback=handle_packet)

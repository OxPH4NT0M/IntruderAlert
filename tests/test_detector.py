"""
tests/test_detector.py
Unit tests for detector.py. These deliberately avoid touching Scapy/live
sockets/root privileges -- they test the pure detection logic by feeding
the same normalized dicts that sniffer.parse_packet() would produce.

Run with: pytest
"""

import sys
import os
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from detector import ThreatDetector, shannon_entropy, PORT_SCAN_THRESHOLD, SYN_FLOOD_THRESHOLD


def make_packet(src_ip="10.0.0.99", dst_ip="10.0.0.1", proto="TCP",
                 src_port=12345, dst_port=80, tcp_flags=None,
                 payload=None, dns_query=None, timestamp=None):
    return {
        "timestamp": timestamp or time.time(),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "proto": proto,
        "src_port": src_port,
        "dst_port": dst_port,
        "tcp_flags": tcp_flags,
        "payload": payload,
        "dns_query": dns_query,
    }


def test_shannon_entropy_of_repeated_char_is_zero():
    assert shannon_entropy("aaaaaaaa") == 0.0


def test_shannon_entropy_of_random_string_is_high():
    # a genuinely random-looking string should score well above the
    # DNS_ENTROPY_THRESHOLD used by the exfil detector
    assert shannon_entropy("x7fQ2z9pL4wK8mN1") > 3.0


def test_port_scan_detected_after_threshold_ports():
    d = ThreatDetector()
    now = time.time()
    alerts = []
    for i in range(PORT_SCAN_THRESHOLD):
        pkt = make_packet(tcp_flags="S", dst_port=1000 + i, timestamp=now)
        alerts.extend(d.process(pkt))

    types = [a.alert_type for a in alerts]
    assert "port_scan" in types


def test_no_port_scan_below_threshold():
    d = ThreatDetector()
    now = time.time()
    alerts = []
    for i in range(PORT_SCAN_THRESHOLD - 2):
        pkt = make_packet(tcp_flags="S", dst_port=2000 + i, timestamp=now)
        alerts.extend(d.process(pkt))

    types = [a.alert_type for a in alerts]
    assert "port_scan" not in types


def test_syn_flood_detected_after_threshold_syns():
    d = ThreatDetector()
    now = time.time()
    alerts = []
    for _ in range(SYN_FLOOD_THRESHOLD):
        pkt = make_packet(tcp_flags="S", dst_port=80, timestamp=now)
        alerts.extend(d.process(pkt))

    types = [a.alert_type for a in alerts]
    assert "syn_flood" in types


def test_credential_leak_detected_in_ftp_payload():
    d = ThreatDetector()
    pkt = make_packet(proto="TCP", tcp_flags="PA", dst_port=21,
                       payload=b"USER admin\r\nPASS hunter2\r\n")
    alerts = d.process(pkt)
    types = [a.alert_type for a in alerts]
    assert "credential_leak" in types


def test_no_credential_leak_on_benign_payload():
    d = ThreatDetector()
    pkt = make_packet(proto="TCP", tcp_flags="PA", dst_port=80,
                       payload=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n")
    alerts = d.process(pkt)
    types = [a.alert_type for a in alerts]
    assert "credential_leak" not in types


def test_dns_exfil_detected_on_high_entropy_query():
    d = ThreatDetector()
    pkt = make_packet(proto="UDP", dst_port=53,
                       dns_query="kX9zQ7wL2pR4mN8vB1cF6tY3.exfil-tunnel.example.com")
    alerts = d.process(pkt)
    types = [a.alert_type for a in alerts]
    assert "dns_exfiltration" in types


def test_no_dns_exfil_on_normal_query():
    d = ThreatDetector()
    pkt = make_packet(proto="UDP", dst_port=53, dns_query="www.google.com")
    alerts = d.process(pkt)
    types = [a.alert_type for a in alerts]
    assert "dns_exfiltration" not in types


def test_alert_cooldown_prevents_immediate_duplicate():
    d = ThreatDetector()
    now = time.time()
    # trip the port scan detector once
    for i in range(PORT_SCAN_THRESHOLD):
        d.process(make_packet(tcp_flags="S", dst_port=3000 + i, timestamp=now))

    # immediately try again with a fresh burst of ports -- should be
    # suppressed by the cooldown since it's still within ALERT_COOLDOWN_SEC
    alerts = []
    for i in range(PORT_SCAN_THRESHOLD):
        alerts.extend(d.process(make_packet(tcp_flags="S", dst_port=4000 + i, timestamp=now + 0.1)))

    types = [a.alert_type for a in alerts]
    assert "port_scan" not in types

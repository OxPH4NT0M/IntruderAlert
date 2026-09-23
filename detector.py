"""
detector.py
Threat detection engine for the Live Threat-Hunting Engine.

Takes normalized packet dicts (from sniffer.parse_packet) and to detects:
  - Port scans / stealth scans (Nmap -sS style)
  - SYN floods
  - Plaintext credential leakage (HTTP Basic Auth, FTP, Telnet)
  - DNS exfiltration (high-entropy / oversized / high-frequency queries)

Each detector returns Alert objects. This module does NOT take action
(no blocking, no webhooks) that's the responder's job.
"""

import re
import math
import time
from collections import defaultdict, deque

# ---------------------------------------------------------------------------
# Tunable thresholds
# adjust these as you test against real Kali traffic.
# Values here are deliberately sensitive for a lab environment; in a real
# network you'd tune these up to reduce false positives.
# ---------------------------------------------------------------------------
PORT_SCAN_WINDOW_SEC = 5        # rolling window to count distinct ports
PORT_SCAN_THRESHOLD = 10        # distinct dst ports from one src within window = scan

SYN_FLOOD_WINDOW_SEC = 2
SYN_FLOOD_THRESHOLD = 40        # bare SYNs from one src within window = flood

DNS_ENTROPY_THRESHOLD = 3.5     # Shannon entropy above this = suspicious subdomain
DNS_LENGTH_THRESHOLD = 40       # query name longer than this (chars) = suspicious
DNS_FREQ_WINDOW_SEC = 10
DNS_FREQ_THRESHOLD = 20         # unique subdomains to same base domain in window

ALERT_COOLDOWN_SEC = 15         # don't re-alert the same src_ip+type more than this often

# Credential patterns -- deliberately simple/readable regexes for plaintext protocols.
CREDENTIAL_PATTERNS = [
    (re.compile(rb"USER\s+\S+", re.IGNORECASE), "FTP username"),
    (re.compile(rb"PASS\s+\S+", re.IGNORECASE), "FTP password"),
    (re.compile(rb"Authorization:\s*Basic\s+\S+", re.IGNORECASE), "HTTP Basic Auth"),
    (re.compile(rb"login:\s*\S+", re.IGNORECASE), "Telnet login"),
    (re.compile(rb"[Pp]assword:\s*\S+"), "Telnet/plaintext password prompt"),
]


class Alert:
    def __init__(self, alert_type, src_ip, severity, details):
        self.alert_type = alert_type
        self.src_ip = src_ip
        self.severity = severity  # "low" | "medium" | "high"
        self.details = details
        self.timestamp = time.time()

    def __repr__(self):
        return (f"[{self.severity.upper()}] {self.alert_type} from {self.src_ip} "
                f"-- {self.details}")


def shannon_entropy(s: str) -> float:
    """Standard Shannon entropy calc. High entropy strings (random-looking)
    are a classic DNS-tunneling signature -- attackers encode exfiltrated
    data into subdomain labels, which looks nothing like a normal hostname."""
    if not s:
        return 0.0
    freq = defaultdict(int)
    for ch in s:
        freq[ch] += 1
    entropy = 0.0
    for count in freq.values():
        p = count / len(s)
        entropy -= p * math.log2(p)
    return entropy


class ThreatDetector:
    def __init__(self):
        # src_ip -> deque of (timestamp, dst_port) for SYN packets
        self._syn_events = defaultdict(deque)
        # src_ip -> deque of timestamps (all SYNs, for flood rate)
        self._syn_flood_events = defaultdict(deque)
        # (base_domain) -> deque of (timestamp, full_query) for DNS freq check
        self._dns_events = defaultdict(deque)
        # (src_ip, alert_type) -> last alert time, to prevent alert spam
        self._last_alert = {}

    # -- internal helpers ---------------------------------------------------

    def _prune(self, dq, window_sec, now):
        while dq and now - dq[0][0] > window_sec:
            dq.popleft()

    def _should_alert(self, src_ip, alert_type, now):
        key = (src_ip, alert_type)
        last = self._last_alert.get(key, 0)
        if now - last >= ALERT_COOLDOWN_SEC:
            self._last_alert[key] = now
            return True
        return False

    @staticmethod
    def _base_domain(qname: str) -> str:
        # crude but effective: last two labels, e.g. "evil-tunnel.example.com" -> "example.com"
        parts = qname.rstrip(".").split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else qname

    # -- detectors ------------------------------------------------------------

    def _check_port_scan(self, info, now):
        if info["proto"] != "TCP" or info["tcp_flags"] != "S":
            return None
        src = info["src_ip"]
        dq = self._syn_events[src]
        dq.append((now, info["dst_port"]))
        self._prune(dq, PORT_SCAN_WINDOW_SEC, now)

        distinct_ports = {p for _, p in dq}
        if len(distinct_ports) >= PORT_SCAN_THRESHOLD and self._should_alert(src, "port_scan", now):
            return Alert(
                "port_scan", src, "medium",
                f"{len(distinct_ports)} distinct ports probed in {PORT_SCAN_WINDOW_SEC}s "
                f"(bare SYN, no handshake completion) -- Nmap-style stealth scan signature."
            )
        return None

    def _check_syn_flood(self, info, now):
        if info["proto"] != "TCP" or info["tcp_flags"] != "S":
            return None
        src = info["src_ip"]
        dq = self._syn_flood_events[src]
        dq.append(now)
        self._prune_flat(dq, SYN_FLOOD_WINDOW_SEC, now)

        if len(dq) >= SYN_FLOOD_THRESHOLD and self._should_alert(src, "syn_flood", now):
            return Alert(
                "syn_flood", src, "high",
                f"{len(dq)} SYN packets in {SYN_FLOOD_WINDOW_SEC}s -- possible SYN flood / DoS attempt."
            )
        return None

    def _prune_flat(self, dq, window_sec, now):
        while dq and now - dq[0] > window_sec:
            dq.popleft()

    def _check_credentials(self, info, now):
        if not info["payload"]:
            return None
        src = info["src_ip"]
        for pattern, label in CREDENTIAL_PATTERNS:
            match = pattern.search(info["payload"])
            if match and self._should_alert(src, f"cred_leak_{label}", now):
                snippet = match.group(0)[:60]
                return Alert(
                    "credential_leak", src, "high",
                    f"{label} observed in plaintext on {info['dst_ip']}:{info['dst_port']} "
                    f"(pattern: {snippet!r})"
                )
        return None

    def _check_dns_exfil(self, info, now):
        qname = info["dns_query"]
        if not qname:
            return None
        src = info["src_ip"]

        # signature 1: length / entropy of the query itself
        label = qname.split(".")[0] if "." in qname else qname
        entropy = shannon_entropy(label)
        if (len(qname) >= DNS_LENGTH_THRESHOLD or entropy >= DNS_ENTROPY_THRESHOLD) \
                and self._should_alert(src, "dns_exfil_entropy", now):
            return Alert(
                "dns_exfiltration", src, "medium",
                f"Suspicious DNS query '{qname}' (len={len(qname)}, entropy={entropy:.2f}) "
                f"-- possible data encoded in subdomain."
            )

        # signature 2: frequency of unique subdomains under the same base domain
        base = self._base_domain(qname)
        dq = self._dns_events[base]
        dq.append((now, qname))
        self._prune(dq, DNS_FREQ_WINDOW_SEC, now)
        distinct_queries = {q for _, q in dq}
        if len(distinct_queries) >= DNS_FREQ_THRESHOLD and self._should_alert(src, "dns_exfil_freq", now):
            return Alert(
                "dns_exfiltration", src, "high",
                f"{len(distinct_queries)} unique subdomains queried under '{base}' "
                f"in {DNS_FREQ_WINDOW_SEC}s -- classic DNS tunneling pattern."
            )
        return None

    # -- public API -----------------------------------------------------------

    def process(self, info):
        """Run a single normalized packet dict through all detectors.
        Returns a list of Alert objects (usually empty)."""
        if info is None:
            return []

        now = info.get("timestamp", time.time())
        alerts = []
        for check in (self._check_port_scan, self._check_syn_flood,
                      self._check_credentials, self._check_dns_exfil):
            result = check(info, now)
            if result:
                alerts.append(result)
        return alerts

# IntruderAlert: Live Threat-Hunting & Automated Mitigation Engine

[![CI](https://github.com/OxPH4NT0M/IntruderAlert/actions/workflows/ci.yml/badge.svg)](https://github.com/OxPH4NT0M/IntruderAlert/actions/workflows/ci.yml)
![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)

A real-time network defense tool that sniffs live traffic, detects offensive
techniques using behavioral heuristics, and automatically responds by
dynamically blocking attacker IPs at the firewall level and alerting via
Discord — a lightweight, self-hosted SOAR (Security Orchestration,
Automation and Response) pipeline built from scratch in Python.

> Built and tested in an isolated home lab (Kali Linux attacker VM vs. macOS
> host, on a host-only virtual network). See [Ethical use](#ethical-use).

## Why I built this

Most beginner security projects stop at "sniff packets and print them."
This project goes further: it implements the full detect → decide → respond
loop that real SOC/blue-team tooling uses, including score-based decision
making (to avoid over-blocking on ambiguous signals) and automatic firewall
remediation with zero manual intervention.

## Architecture

```
Kali VM (attacker, isolated lab network)
        |
        v
sniffer.py  -- raw packet capture (Scapy) --------------------------+
        |                                                            |
        v                                                            |
detector.py -- heuristic detection engine                            |
   - Port/stealth scan detection (Nmap -sS signature)                |
   - SYN flood detection                                             |
   - Plaintext credential leak detection (FTP/HTTP/Telnet)           |
   - DNS exfiltration detection (entropy + frequency analysis)       |
        |                                                            |
        v                                                            |
responder.py -- scoring + automated response                         |
   - Decaying threat score per source IP                             |
   - pfctl dynamic firewall blocking (macOS pf)                      |
   - Discord webhook alerting                                        |
        |                                                            |
        v                                                            |
logger.py -- rotating file logs (/var/log/threat-hunter/engine.log)  |
        |                                                            |
launchd daemon -- persistent background service, auto-restart -------+
```

## Detection techniques

| Detector | Signal | Why it works |
|---|---|---|
| Port scan | ≥10 distinct destination ports touched by one IP within 5s, via bare SYN packets | Matches Nmap's default `-sS` stealth scan, which never completes the TCP handshake |
| SYN flood | ≥40 SYN packets from one IP within 2s | Abnormal SYN rate independent of port diversity indicates a DoS attempt |
| Credential leak | Regex match on raw payload for FTP `USER`/`PASS`, HTTP Basic Auth, Telnet login prompts | These protocols transmit credentials in cleartext; catching them demonstrates why TLS matters |
| DNS exfiltration | High Shannon entropy or excessive length in DNS query labels, or high frequency of unique subdomains to one base domain | Classic signature of DNS tunneling tools (e.g. dnscat2, iodine), which encode stolen data into subdomains |

## Automated response

Each alert contributes points to a per-IP threat score (`low=1, medium=3,
high=6`), which decays over 5 minutes. Once an IP's score crosses the
configured threshold, the engine:
1. Adds the IP to a macOS `pf` firewall table (`pfctl -t blocklist -T add`),
   instantly dropping all further traffic from it with no ruleset reload
2. Sends a formatted alert (source IP, severity, score, action taken) to a
   Discord channel via webhook

## Setup

1. `python3 -m venv venv && source venv/bin/activate`
2. `pip install -r requirements.txt`
3. Configure macOS `pf` with a persistent `<blocklist>` table (see `pf.conf`
   snippet below)
4. `cp .env.example .env` and fill in your real Discord webhook URL
5. Edit `config.py`'s `WHITELIST` set with your own gateway/host IPs
6. Run: `sudo python3 engine.py <interface>`

`pf.conf` addition:
```
table <blocklist> persist
block drop from <blocklist> to any
```

Optional: install as a persistent background service via the included
`com.threathunter.engine.plist` (`launchd` daemon).

## Testing

Unit tests cover the pure detection logic (entropy scoring, threshold
behavior, cooldown suppression) without requiring root, Scapy, or live
traffic — they run in CI on every push.

```
pip install -r requirements-dev.txt
pytest tests/ -v
```

## Lab environment

Built and tested against a Kali Linux VM (attacker) running in an isolated
host-only virtual network via UTM, targeting the host macOS machine
(defender) — no traffic ever leaves the local virtual network.

## Project structure

```
IntruderAlert/
├── engine.py                       # entry point: wires sniffer -> detector -> responder
├── sniffer.py                      # raw packet capture and normalization (Scapy)
├── detector.py                     # heuristic detection engine
├── responder.py                    # scoring, pfctl blocking, Discord alerts
├── config.py                       # thresholds, whitelist, loads secrets from .env
├── logger.py                       # rotating file logging
├── tests/
│   └── test_detector.py            # unit tests for detection logic
├── .github/workflows/ci.yml        # GitHub Actions: runs tests on push/PR
├── com.threathunter.engine.plist   # launchd service definition
├── .env.example                    # template for secrets (copy to .env, gitignored)
├── requirements.txt
└── requirements-dev.txt
```

## Ethical use

This tool is built to monitor and defend networks and systems you own or
have explicit authorization to test. Do not point it at, or use it to
generate attack traffic against, systems you don't own or lack permission
to test.

## Possible future improvements

- Cross-platform support (iptables for Linux, Windows Firewall via PowerShell)
- A small web dashboard for live score/alert visualization
- Machine-learning-based anomaly detection to complement the heuristic rules
- Slack/PagerDuty alert integrations alongside Discord
- Auto-expiring blocks (unblock after N hours) instead of permanent

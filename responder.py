"""
responder.py
Automated response engine (the "SOAR" piece) for the Live Threat-Hunting Engine.

Takes Alert objects from detector.py, maintains a decaying threat score per
source IP, and when the score crosses BLOCK_THRESHOLD:
  1. Adds the IP to the pf <blocklist> table (instant, no ruleset reload)
  2. Fires a formatted alert to the configured Discord webhook

Blocking and alerting are deliberately separate calls so one failing
(e.g. no internet for the webhook) never prevents the other from working.
"""

import subprocess
import time
from collections import defaultdict

import requests

import config
from logger import setup_logger

log = setup_logger()


class ResponseEngine:
    def __init__(self):
        # src_ip -> list of (timestamp, points) -- decaying score history
        self._score_events = defaultdict(list)
        self._blocked_ips = set()

        self._sync_blocked_ips_from_pf()

    # -- pf table sync ----------------------------------------------------

    def _sync_blocked_ips_from_pf(self):
        """On startup, read whatever's already in the pf table so we don't
        lose track of state across restarts."""
        try:
            result = subprocess.run(
                ["pfctl", "-t", config.PF_TABLE, "-T", "show"],
                capture_output=True, text=True, check=True
            )
            for line in result.stdout.splitlines():
                ip = line.strip()
                if ip:
                    self._blocked_ips.add(ip)
            if self._blocked_ips:
                log.info(f"Loaded {len(self._blocked_ips)} already-blocked IP(s) from pf table.")
        except subprocess.CalledProcessError as e:
            log.error(f"Could not read pf table '{config.PF_TABLE}': {e.stderr.strip()}")
            log.error("Did you complete the pf.conf setup in Step 4a?")

    # -- scoring ------------------------------------------------------------

    def _current_score(self, src_ip, now):
        events = self._score_events[src_ip]
        # prune decayed events
        events[:] = [(t, p) for t, p in events if now - t <= config.SCORE_DECAY_SEC]
        return sum(p for _, p in events)

    def _add_score(self, src_ip, points, now):
        self._score_events[src_ip].append((now, points))

    # -- actions ------------------------------------------------------------

    def _block_ip(self, ip):
        if ip in self._blocked_ips:
            return True
        try:
            subprocess.run(
                ["pfctl", "-t", config.PF_TABLE, "-T", "add", ip],
                capture_output=True, text=True, check=True
            )
            self._blocked_ips.add(ip)
            log.warning(f"BLOCKED {ip} -- added to pf table '{config.PF_TABLE}'")
            return True
        except subprocess.CalledProcessError as e:
            log.error(f"Failed to block {ip}: {e.stderr.strip()}")
            return False

    def unblock_ip(self, ip):
        """Manual escape hatch -- call this (or use pfctl directly) if you
        need to un-block something, e.g. during testing."""
        try:
            subprocess.run(
                ["pfctl", "-t", config.PF_TABLE, "-T", "delete", ip],
                capture_output=True, text=True, check=True
            )
            self._blocked_ips.discard(ip)
            log.warning(f"UNBLOCKED {ip} -- removed from pf table.")
            return True
        except subprocess.CalledProcessError as e:
            log.error(f"Failed to unblock {ip}: {e.stderr.strip()}")
            return False

    def _send_discord_alert(self, alert, blocked, score):
        if "PASTE_YOUR_WEBHOOK_HERE" in config.DISCORD_WEBHOOK_URL:
            log.warning("Discord webhook not configured -- skipping alert. Edit config.py.")
            return

        color = {"low": 0xFFD700, "medium": 0xFF8C00, "high": 0xFF0000}.get(alert.severity, 0x808080)
        embed = {
            "title": f"🚨 {alert.alert_type.replace('_', ' ').title()}",
            "description": alert.details,
            "color": color,
            "fields": [
                {"name": "Source IP", "value": alert.src_ip, "inline": True},
                {"name": "Severity", "value": alert.severity, "inline": True},
                {"name": "Threat Score", "value": str(round(score, 1)), "inline": True},
                {"name": "Action Taken", "value": "🔒 IP Blocked" if blocked else "👁️ Logged only", "inline": False},
            ],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(alert.timestamp)),
        }

        try:
            resp = requests.post(config.DISCORD_WEBHOOK_URL, json={"embeds": [embed]}, timeout=5)
            resp.raise_for_status()
        except requests.RequestException as e:
            log.error(f"Failed to send Discord alert: {e}")

    # -- public API -----------------------------------------------------------

    def handle_alert(self, alert):
        """Call this with every Alert produced by detector.py."""
        src_ip = alert.src_ip
        now = alert.timestamp

        if src_ip in config.WHITELIST:
            log.info(f"Ignoring alert for whitelisted IP {src_ip}")
            return

        points = config.SEVERITY_SCORES.get(alert.severity, 1)
        self._add_score(src_ip, points, now)
        score = self._current_score(src_ip, now)

        log.info(f"SCORE {src_ip} -> {score} (threshold {config.BLOCK_THRESHOLD}) | latest: {alert}")

        blocked = False
        if score >= config.BLOCK_THRESHOLD:
            blocked = self._block_ip(src_ip)

        # Alert on every high-severity hit, or whenever we take a block action.
        if alert.severity == "high" or blocked:
            self._send_discord_alert(alert, blocked, score)

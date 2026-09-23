"""
config.py
Central configuration for the Live Threat-Hunting Engine.

Secrets (the Discord webhook URL) are loaded from environment variables /
a local .env file, NOT hard-coded here -- this file is safe to commit to a
public repo. Copy .env.example to .env and fill in your real webhook there;
.env is gitignored so it never gets pushed.
"""

import os
from dotenv import load_dotenv

load_dotenv()  # reads .env in the project root, if present; no-op if missing

# --- Discord ---------------------------------------------------------------
DISCORD_WEBHOOK_URL = os.environ.get(
    "DISCORD_WEBHOOK_URL", "https://discord.com/api/webhooks/PASTE_YOUR_WEBHOOK_HERE"
)

# --- Response engine ---------------------------------------------------------
# Points added to an IP's running score per alert severity.
SEVERITY_SCORES = {
    "low": 1,
    "medium": 3,
    "high": 6,
}

# Once an IP's cumulative score reaches this, it gets blocked.
BLOCK_THRESHOLD = 6

WHITELIST = {
    "127.0.0.1",
}

# Name of the pf table we add/remove IPs from. Must match /etc/pf.conf.
PF_TABLE = "blocklist"

# How long (seconds) a score contributes before "decaying"
SCORE_DECAY_SEC = 300

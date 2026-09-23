"""
logger.py
Centralized logging for the Live Threat-Hunting Engine.

Writes to a rotating log file (so it never grows unbounded) AND to the
console. When running under launchd, only the file log matters
since there's no visible terminal but keeping console output too makes
manual testing much easier.
"""

import logging
import os
from logging.handlers import RotatingFileHandler

LOG_DIR = "/var/log/threat-hunter"
LOG_FILE = os.path.join(LOG_DIR, "engine.log")


def setup_logger():
    os.makedirs(LOG_DIR, exist_ok=True)

    logger = logging.getLogger("threat_hunter")
    logger.setLevel(logging.INFO)

    if logger.handlers:
        # avoid duplicate handlers if setup_logger() gets called more than once
        return logger

    fmt = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )

    # Rotates at 5MB, keeps 3 old copies plenty for a home-lab engine
    file_handler = RotatingFileHandler(LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=3)
    file_handler.setFormatter(fmt)
    logger.addHandler(file_handler)

    console_handler = logging.StreamHandler()
    console_handler.setFormatter(fmt)
    logger.addHandler(console_handler)

    return logger

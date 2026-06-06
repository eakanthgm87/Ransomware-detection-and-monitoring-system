#!/usr/bin/env python3
"""
VaultShield Guardian — Main Entry Point
=========================================
Run this script to start the Guardian daemon.

Usage:
    python guardian.py start --paths /data /documents --p2p-port 9000
    python guardian.py stop
    python guardian.py status
    python guardian.py prescan --paths /data
    python guardian.py simulate --target-dir /tmp/test

Or use as a module:
    python -m guardian_standalone.cli start --paths /data
"""

import sys
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from guardian_standalone.cli import guardian

if __name__ == "__main__":
    guardian()

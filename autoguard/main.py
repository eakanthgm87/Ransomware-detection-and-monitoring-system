#!/usr/bin/env python3
"""
VaultShield AutoGuard — Main Entry Point
==========================================
Run:  python main.py scan <path>
      python main.py status
      python main.py stop
      python main.py simulate <path>
"""

import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from guardian.cli import main

if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
⚠️  RANSOMWARE ATTACK SIMULATOR ⚠️
====================================
Simulates a ransomware attack by rapidly encrypting 15 files
in the _demo folder within 1 second.

The AutoGuard daemon should:
  1. DETECT this within milliseconds (15 files > 7-file threshold)
  2. KILL this script's process
  3. RECOVER all 15 files from the P2P mesh

Usage:
  python3 attack.py
"""

import os
import sys
import time

DEMO_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "protected", "_demo")
FILES_TO_ENCRYPT = 15

def encrypt_file(path: str) -> None:
    """Overwrite file with random bytes (simulating encryption)."""
    encrypted = os.urandom(1024)
    with open(path, "wb") as f:
        f.write(b"ENCRYPTED_BY_RANSOMWARE\n")
        f.write(encrypted)

def main():
    if not os.path.isdir(DEMO_DIR):
        print(f"❌ Demo directory not found: {DEMO_DIR}")
        sys.exit(1)

    files = sorted([
        os.path.join(DEMO_DIR, f)
        for f in os.listdir(DEMO_DIR)
        if f.startswith("document_") and f.endswith(".txt")
    ])

    if len(files) < FILES_TO_ENCRYPT:
        print(f"❌ Need at least {FILES_TO_ENCRYPT} files, found {len(files)}")
        sys.exit(1)

    targets = files[:FILES_TO_ENCRYPT]

    print(f"""
╔══════════════════════════════════════════════════════════════╗
║  ⚠️  RANSOMWARE ATTACK SIMULATION                           ║
║                                                              ║
║  PID: {os.getpid():<54} ║
║  Target: {DEMO_DIR:<50} ║
║  Files to encrypt: {FILES_TO_ENCRYPT:<40} ║
║                                                              ║
║  Starting attack in 3 seconds...                             ║
╚══════════════════════════════════════════════════════════════╝
""")

    # Countdown
    for i in range(3, 0, -1):
        print(f"  💀 Attacking in {i}...")
        time.sleep(1)

    print(f"\n  🔒 ENCRYPTING {FILES_TO_ENCRYPT} FILES NOW!\n")

    start = time.time()
    encrypted_count = 0

    for fpath in targets:
        try:
            encrypt_file(fpath)
            encrypted_count += 1
            basename = os.path.basename(fpath)
            print(f"  🔐 Encrypted: {basename}")
        except Exception as e:
            print(f"  ❌ Failed: {os.path.basename(fpath)} — {e}")

    elapsed = time.time() - start
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║  💀 ATTACK COMPLETE                                          ║
║  Encrypted: {encrypted_count}/{FILES_TO_ENCRYPT} files in {elapsed:.3f}s                          ║
║                                                              ║
║  If AutoGuard is running, it should have:                    ║
║    1. DETECTED the rapid file modification                   ║
║    2. KILLED this process (PID {os.getpid()})                          ║
║    3. RECOVERED files from P2P mesh                          ║
╚══════════════════════════════════════════════════════════════╝
""")

    # Keep the process alive so AutoGuard can kill it
    print("  ⏳ Waiting for AutoGuard to kill this process...")
    print("     (Press Ctrl+C to exit manually)\n")
    try:
        while True:
            time.sleep(0.1)
    except KeyboardInterrupt:
        print("\n  👋 Attack script exited.")


if __name__ == "__main__":
    main()

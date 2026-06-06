"""
VaultShield AutoGuard — CLI Interface
=======================================
Commands:
  guardian scan <path>   — Start continuous monitoring + P2P backup
  guardian status        — Show daemon status
  guardian stop          — Stop the daemon
  guardian simulate <path> — Run a ransomware simulation for testing
"""

from __future__ import annotations

import json
import os
import signal
import sys
import time
from pathlib import Path


def main() -> None:
    """CLI entry point."""
    args = sys.argv[1:]

    if not args:
        _print_usage()
        sys.exit(1)

    command = args[0].lower()

    if command == "scan" and len(args) >= 2:
        _cmd_scan(args[1])
    elif command == "status":
        _cmd_status()
    elif command == "stop":
        _cmd_stop()
    elif command == "simulate" and len(args) >= 2:
        _cmd_simulate(args[1])
    elif command in ("help", "--help", "-h"):
        _print_usage()
    else:
        print(f"Unknown command: {command}")
        _print_usage()
        sys.exit(1)


# ═══════════════════════════════════════════════════════════════
# COMMANDS
# ═══════════════════════════════════════════════════════════════

def _cmd_scan(path: str) -> None:
    """Start continuous monitoring + P2P backup on a directory."""
    target = Path(path).resolve()
    if not target.is_dir():
        print(f"❌ Error: '{path}' is not a directory")
        sys.exit(1)

    from .config import CONFIG
    CONFIG["protected_paths"] = [str(target)]

    from .daemon import GuardianDaemon

    print(f"\n🛡️  Starting VaultShield AutoGuard on: {target}\n")

    daemon = GuardianDaemon(str(target))
    try:
        daemon.run_forever()
    except KeyboardInterrupt:
        daemon.stop()
        print("\n👋 Guardian stopped.")
    except Exception as e:
        print(f"\n❌ Fatal error: {e}")
        daemon.stop()
        sys.exit(1)


def _cmd_status() -> None:
    """Show daemon status."""
    from .config import PID_FILE

    if not PID_FILE.exists():
        print("⚪ Guardian is NOT running")
        print("   Start with: guardian scan <path>")
        return

    pid = int(PID_FILE.read_text().strip())
    try:
        os.kill(pid, 0)  # Check if process exists
        print(f"🟢 Guardian is RUNNING (PID {pid})")

        # Try to read stats from shared state
        from .config import DATA_DIR
        stats_file = DATA_DIR / "status.json"
        if stats_file.exists():
            stats = json.loads(stats_file.read_text())
            print(f"   Protected: {stats.get('protected_path', '?')}")
            print(f"   Uptime: {stats.get('uptime_seconds', 0):.0f}s")
            print(f"   Threats: {stats.get('threats_handled', 0)}")
            print(f"   Recoveries: {stats.get('recoveries_completed', 0)}")
    except ProcessLookupError:
        print(f"⚠️  Stale PID file (PID {pid} not found)")
        PID_FILE.unlink(missing_ok=True)


def _cmd_stop() -> None:
    """Stop the daemon."""
    from .config import PID_FILE

    if not PID_FILE.exists():
        print("⚪ Guardian is not running")
        return

    pid = int(PID_FILE.read_text().strip())
    try:
        os.kill(pid, signal.SIGTERM)
        print(f"🛑 Sent SIGTERM to Guardian (PID {pid})")

        # Wait for it to exit
        for _ in range(10):
            time.sleep(0.5)
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                print("✅ Guardian stopped successfully")
                PID_FILE.unlink(missing_ok=True)
                return

        print("⚠️  Guardian did not stop within 5s, sending SIGKILL")
        os.kill(pid, signal.SIGKILL)
        PID_FILE.unlink(missing_ok=True)
    except ProcessLookupError:
        print(f"⚠️  Process {pid} not found, cleaning up PID file")
        PID_FILE.unlink(missing_ok=True)
    except PermissionError:
        print(f"❌ Permission denied to stop PID {pid}")


def _cmd_simulate(path: str) -> None:
    """
    Simulate a ransomware attack for testing.
    Creates a test directory, populates it with files,
    starts the guardian, then rapidly encrypts files.
    """
    target = Path(path).resolve()

    print(
        "\n"
        "╔══════════════════════════════════════════════════════╗\n"
        "║  🧪 RANSOMWARE SIMULATION                            \n"
        "║                                                      \n"
        "║  This will:                                          \n"
        "║  1. Create 15 test files in the target directory     \n"
        "║  2. Start the Guardian daemon                        \n"
        "║  3. Wait 3 seconds                                   \n"
        "║  4. Rapidly overwrite 10 files (simulating ransomware)\n"
        "║  5. The Guardian should detect, kill, and recover    \n"
        "╚══════════════════════════════════════════════════════╝\n"
    )

    # Create test directory
    test_dir = target / "_simulation_test"
    test_dir.mkdir(parents=True, exist_ok=True)

    # Create test files
    print("📁 Creating test files...")
    test_files = []
    for i in range(15):
        f = test_dir / f"document_{i:03d}.txt"
        content = f"This is test document {i}.\nCreated for ransomware simulation.\nOriginal content — should be recovered.\n" * 10
        f.write_text(content)
        test_files.append(f)
        print(f"   Created: {f.name}")

    from .config import CONFIG
    CONFIG["protected_paths"] = [str(test_dir)]

    # Use dry_run for simulation (don't actually kill our own process)
    CONFIG["dry_run"] = True

    from .daemon import GuardianDaemon

    print("\n🛡️  Starting Guardian on simulation directory...")
    daemon = GuardianDaemon(str(test_dir))
    daemon.start()

    print("\n⏳ Waiting 3 seconds for backup to complete...\n")
    time.sleep(3)

    # Simulate ransomware attack
    print("💀 SIMULATING RANSOMWARE ATTACK — rapidly overwriting files...")
    import threading

    def _attack():
        """Rapid file overwrite simulating encryption."""
        for i in range(10):
            f = test_files[i]
            # Overwrite with "encrypted" content
            encrypted = os.urandom(1024)
            f.write_bytes(encrypted)
            print(f"   🔒 Encrypted: {f.name}")
        print("\n   ⚡ Attack complete — 10 files encrypted\n")

    attack_thread = threading.Thread(target=_attack, daemon=True)
    attack_thread.start()
    attack_thread.join()

    # Wait for detection and recovery
    print("⏳ Waiting for detection and recovery...")
    time.sleep(5)

    # Check results
    print("\n📋 Post-attack verification:")
    recovered = 0
    for f in test_files[:10]:
        if f.exists():
            content = f.read_text(errors="replace")
            if "Original content" in content:
                print(f"   ✅ {f.name} — RECOVERED (original content)")
                recovered += 1
            else:
                print(f"   ❌ {f.name} — STILL ENCRYPTED")
        else:
            print(f"   ❌ {f.name} — MISSING")

    print(f"\n   Result: {recovered}/10 files recovered\n")

    daemon.stop()


# ═══════════════════════════════════════════════════════════════
# USAGE
# ═══════════════════════════════════════════════════════════════

def _print_usage() -> None:
    print("""
╔══════════════════════════════════════════════════════════════╗
║  VaultShield AutoGuard — Autonomous Ransomware Defense      ║
╠══════════════════════════════════════════════════════════════╣
║                                                              ║
║  USAGE:                                                      ║
║    guardian scan <path>      Start monitoring + P2P backup   ║
║    guardian status           Show daemon status               ║
║    guardian stop             Stop the daemon                  ║
║    guardian simulate <path>  Run ransomware simulation        ║
║    guardian help             Show this help                   ║
║                                                              ║
║  EXAMPLES:                                                   ║
║    guardian scan /home/user/documents                         ║
║    guardian scan ./protected                                  ║
║    guardian simulate /tmp                                     ║
║                                                              ║
║  The system will:                                            ║
║    1. Backup all files to P2P mesh (preemptive)              ║
║    2. Monitor for ransomware (7-10 files/1s threshold)       ║
║    3. Auto-kill malicious processes                          ║
║    4. Auto-recover files from P2P mesh                       ║
║                                                              ║
║  All operations are FULLY AUTOMATIC after starting.          ║
╚══════════════════════════════════════════════════════════════╝
""")


if __name__ == "__main__":
    main()

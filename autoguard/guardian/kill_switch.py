"""
VaultShield AutoGuard — Kill Switch
=====================================
Freezes, forensically captures, and terminates malicious processes.

Sequence:
  1. SIGSTOP  → freeze the process instantly
  2. Capture  → command line, exe path, parent tree, open handles
  3. SIGKILL  → recursive tree kill (children first)
  4. Block    → chmod -x the executable to prevent relaunch
"""

from __future__ import annotations

import json
import logging
import os
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .config import CONFIG

logger = logging.getLogger("guardian.killswitch")

# ═══════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════

@dataclass
class KillResult:
    """Result of a kill-switch execution."""
    pid: int
    process_name: str
    success: bool = False
    action: str = ""          # "killed", "suspended", "dry_run", "refused"
    error: str = ""
    forensics: dict = field(default_factory=dict)
    children_killed: int = 0
    exe_blocked: bool = False
    elapsed_ms: float = 0.0


# ═══════════════════════════════════════════════════════════════
# KILL SWITCH
# ═══════════════════════════════════════════════════════════════

class KillSwitch:
    """
    Autonomous process termination engine.

    Safety guards:
      • Never kills PID < 100 (system processes)
      • Never kills own process
      • Never kills protected process names (sshd, bash, etc.)
      • Dry-run mode available
    """

    def __init__(self):
        self._kill_log: list[KillResult] = []
        self._blocked_exes: set[str] = set()

    def execute(self, pid: int, reason: str = "",
                dry_run: bool | None = None) -> KillResult:
        """
        Full kill sequence: freeze → capture → kill → block.
        Returns KillResult with forensics.
        """
        start = time.time()
        dry = dry_run if dry_run is not None else CONFIG.get("dry_run", False)

        result = KillResult(pid=pid, process_name="unknown")

        # ── Safety checks ─────────────────────────────────────
        if pid in CONFIG.get("protected_pids", set()):
            result.action = "refused"
            result.error = f"PID {pid} is protected"
            logger.warning("REFUSED: %s", result.error)
            return result

        if pid == os.getpid():
            result.action = "refused"
            result.error = "Cannot kill own process"
            logger.warning("REFUSED: %s", result.error)
            return result

        if pid < 100:
            result.action = "refused"
            result.error = f"PID {pid} is a system process"
            logger.warning("REFUSED: %s", result.error)
            return result

        # ── Resolve process info ──────────────────────────────
        try:
            import psutil
            proc = psutil.Process(pid)
            result.process_name = proc.name()

            # Check protected names
            if result.process_name.lower() in CONFIG.get("protected_processes", set()):
                result.action = "refused"
                result.error = f"Process '{result.process_name}' is protected"
                logger.warning("REFUSED: %s", result.error)
                return result

            # ── Step 1: FREEZE (SIGSTOP) ──────────────────────
            if not dry:
                try:
                    proc.suspend()
                    logger.critical("⏸  SUSPENDED PID %d (%s)", pid, result.process_name)
                except Exception as e:
                    logger.warning("Suspend failed: %s", e)

            # ── Step 2: FORENSIC CAPTURE ──────────────────────
            forensics = self._capture_forensics(proc)
            result.forensics = forensics

            logger.info(
                "📋 Forensics captured for PID %d:\n"
                "   Name: %s\n"
                "   Exe:  %s\n"
                "   Cmd:  %s\n"
                "   Parent: %s (PID %s)",
                pid,
                forensics.get("name", "?"),
                forensics.get("exe", "?"),
                forensics.get("cmdline", "?"),
                forensics.get("parent_name", "?"),
                forensics.get("parent_pid", "?"),
            )

            # ── Step 3: KILL PROCESS TREE ─────────────────────
            if dry:
                result.action = "dry_run"
                result.success = True
                logger.warning(
                    "🔶 DRY RUN: Would kill PID %d (%s) — %s",
                    pid, result.process_name, reason,
                )
            else:
                children = proc.children(recursive=True)
                for child in reversed(children):
                    try:
                        child.kill()
                        result.children_killed += 1
                    except Exception:
                        pass

                proc.kill()
                result.action = "killed"
                result.success = True
                logger.critical(
                    "☠️  KILLED PID %d (%s) + %d children — %s",
                    pid, result.process_name, result.children_killed, reason,
                )

            # ── Step 4: BLOCK EXECUTABLE ──────────────────────
            if not dry and CONFIG.get("block_executable", True):
                exe = forensics.get("exe", "")
                if exe and os.path.exists(exe):
                    try:
                        current = os.stat(exe).st_mode
                        os.chmod(exe, current & ~0o111)
                        self._blocked_exes.add(exe)
                        result.exe_blocked = True
                        logger.critical("🚫 BLOCKED executable: %s", exe)
                    except PermissionError:
                        logger.warning("Cannot block %s (permission denied)", exe)

        except ImportError:
            # psutil not available — fall back to os.kill
            if not dry:
                try:
                    os.kill(pid, signal.SIGSTOP)
                    time.sleep(0.01)
                    os.kill(pid, signal.SIGKILL)
                    result.action = "killed"
                    result.success = True
                except ProcessLookupError:
                    result.action = "not_found"
                    result.error = "Process not found"
                except PermissionError:
                    result.action = "permission_denied"
                    result.error = "Permission denied"
            else:
                result.action = "dry_run"
                result.success = True

        except Exception as e:
            result.error = str(e)
            logger.error("Kill switch error: %s", e)

        result.elapsed_ms = (time.time() - start) * 1000
        self._kill_log.append(result)

        # Write audit log
        self._audit(result, reason)

        return result

    # ─── Forensics capture ────────────────────────────────────

    @staticmethod
    def _capture_forensics(proc) -> dict:
        """Capture process forensic data before killing."""
        forensics: dict = {}
        try:
            forensics["name"] = proc.name()
            forensics["pid"] = proc.pid
            forensics["exe"] = proc.exe()
            forensics["cmdline"] = " ".join(proc.cmdline())
            forensics["cwd"] = proc.cwd()
            forensics["create_time"] = proc.create_time()
            forensics["username"] = proc.username()
            forensics["status"] = proc.status()
            forensics["cpu_percent"] = proc.cpu_percent()
            forensics["memory_mb"] = round(proc.memory_info().rss / (1024*1024), 1)

            # Open files
            try:
                forensics["open_files"] = [
                    f.path for f in (proc.open_files() or [])
                ][:50]
            except Exception:
                forensics["open_files"] = []

            # Parent chain
            parent_chain = []
            p = proc
            for _ in range(10):
                try:
                    p = p.parent()
                    if p is None:
                        break
                    parent_chain.append({"pid": p.pid, "name": p.name()})
                except Exception:
                    break
            forensics["parent_chain"] = parent_chain
            if parent_chain:
                forensics["parent_pid"] = parent_chain[0]["pid"]
                forensics["parent_name"] = parent_chain[0]["name"]

            # Children
            forensics["children"] = [
                {"pid": c.pid, "name": c.name()}
                for c in proc.children(recursive=True)
            ][:20]

        except Exception as e:
            forensics["capture_error"] = str(e)

        return forensics

    # ─── Audit ────────────────────────────────────────────────

    @staticmethod
    def _audit(result: KillResult, reason: str) -> None:
        try:
            audit_path = CONFIG.get("audit_file", "")
            if not audit_path:
                return
            entry = {
                "timestamp": time.time(),
                "event": "kill_switch",
                "pid": result.pid,
                "process": result.process_name,
                "action": result.action,
                "success": result.success,
                "reason": reason,
                "children_killed": result.children_killed,
                "exe_blocked": result.exe_blocked,
                "elapsed_ms": round(result.elapsed_ms, 2),
                "error": result.error,
            }
            with open(audit_path, "a") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception:
            pass

    @property
    def stats(self) -> dict:
        return {
            "total_kills": len(self._kill_log),
            "successful": sum(1 for r in self._kill_log if r.success),
            "refused": sum(1 for r in self._kill_log if r.action == "refused"),
            "blocked_exes": list(self._blocked_exes),
        }

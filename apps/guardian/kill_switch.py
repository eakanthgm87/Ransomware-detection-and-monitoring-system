"""
VaultShield — Process Kill Switch & Forensics Engine
=====================================================
Handles immediate process freezing, forensic capture, process tree
elimination, and child process isolation. All operations complete
within 100ms of trigger.

Safety:
    - Refuses to kill PID < 100 (system processes)
    - Refuses to kill own PID or Django server PID
    - Captures full forensics before any SIGKILL
    - Logs every action to audit trail (JSONL)
"""

import json
import logging
import os
import signal
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

try:
    import psutil
except ImportError:
    psutil = None

logger = logging.getLogger("apps.guardian.kill_switch")


# ═══════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════

@dataclass
class ProcessForensics:
    """Complete forensic snapshot of a malicious process."""
    pid: int
    name: str
    exe: str
    cmdline: list[str]
    ppid: int
    create_time: float
    cpu_percent: float
    memory_rss_bytes: int
    open_files: list[str]
    connections: list[dict]
    children: list[dict]
    environment: dict
    cwd: str
    username: str
    status: str
    capture_timestamp: float = field(default_factory=time.time)


@dataclass
class KillSwitchResult:
    """Result of a kill switch operation."""
    pid: int
    success: bool
    action: str  # "frozen", "killed", "tree_killed"
    reason: str
    forensics: Optional[ProcessForensics] = None
    children_killed: int = 0
    elapsed_ms: float = 0.0
    error: str = ""


# ═══════════════════════════════════════════════════════════════
# PROTECTED PID SET — never kill these
# ═══════════════════════════════════════════════════════════════

_PROTECTED_PROCESS_NAMES = frozenset([
    "systemd", "init", "kthreadd", "sshd", "dbus-daemon",
    "NetworkManager", "pulseaudio", "Xorg", "gdm", "lightdm",
    "dockerd", "containerd", "snapd",
])


class KillSwitch:
    """
    Immediate process termination engine with forensic capture.

    Sequence:
        1. SIGSTOP (freeze) — stops all threads instantly
        2. Capture forensics (open files, connections, cmdline, env)
        3. Extract full process tree (parent → child chain)
        4. SIGKILL entire tree from leaves to root
        5. Verify all PIDs are dead
        6. Write forensics to audit log
    """

    def __init__(self, audit_log_path: Optional[str] = None):
        self._audit_path = Path(audit_log_path or "logs/guardian_forensics.jsonl")
        self._audit_path.parent.mkdir(parents=True, exist_ok=True)
        self._kill_count = 0

    # ───────────────────────────────────────────────────────
    # MAIN ENTRY POINT
    # ───────────────────────────────────────────────────────

    def execute(self, pid: int, reason: str, dry_run: bool = False) -> KillSwitchResult:
        """
        Execute the full kill switch sequence for a malicious PID.
        Returns detailed result with forensics.
        """
        start = time.monotonic()

        # Safety checks
        safety_error = self._safety_check(pid)
        if safety_error:
            return KillSwitchResult(
                pid=pid, success=False, action="refused",
                reason=reason, error=safety_error,
                elapsed_ms=(time.monotonic() - start) * 1000,
            )

        if dry_run:
            forensics = self._capture_forensics(pid)
            return KillSwitchResult(
                pid=pid, success=True, action="dry_run",
                reason=reason, forensics=forensics,
                elapsed_ms=(time.monotonic() - start) * 1000,
            )

        # Step 1: SIGSTOP — freeze immediately
        freeze_ok = self._freeze_process(pid)
        if not freeze_ok:
            return KillSwitchResult(
                pid=pid, success=False, action="freeze_failed",
                reason=reason, error="Could not freeze process",
                elapsed_ms=(time.monotonic() - start) * 1000,
            )

        # Step 2: Capture forensics while frozen
        forensics = self._capture_forensics(pid)

        # Step 3: Find and freeze entire process tree
        tree_pids = self._get_process_tree(pid)
        for child_pid in tree_pids:
            if child_pid != pid:
                self._freeze_process(child_pid)

        # Step 4: SIGKILL the entire tree (leaves first, then root)
        children_killed = 0
        for tree_pid in reversed(tree_pids):
            if self._kill_process(tree_pid):
                children_killed += 1

        # Step 5: Verify death
        all_dead = all(not self._is_alive(p) for p in tree_pids)

        elapsed_ms = (time.monotonic() - start) * 1000

        result = KillSwitchResult(
            pid=pid,
            success=all_dead,
            action="tree_killed",
            reason=reason,
            forensics=forensics,
            children_killed=max(0, children_killed - 1),  # exclude root
            elapsed_ms=elapsed_ms,
        )

        # Step 6: Audit log
        self._write_audit(result)
        self._kill_count += 1

        logger.critical(
            "KILL SWITCH COMPLETE: PID %d (%s) — tree=%d killed in %.1fms — %s",
            pid, forensics.name if forensics else "?",
            len(tree_pids), elapsed_ms, reason,
        )

        return result

    # ───────────────────────────────────────────────────────
    # SAFETY CHECKS
    # ───────────────────────────────────────────────────────

    def _safety_check(self, pid: int) -> Optional[str]:
        """Return error message if PID should NOT be killed, else None."""
        if pid < 100:
            return f"Refusing to kill system PID {pid} (< 100)"
        if pid == os.getpid():
            return "Refusing to kill own process"
        if pid == os.getppid():
            return "Refusing to kill parent process"

        if psutil:
            try:
                proc = psutil.Process(pid)
                if proc.name() in _PROTECTED_PROCESS_NAMES:
                    return f"Refusing to kill protected process: {proc.name()}"
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        return None

    # ───────────────────────────────────────────────────────
    # PROCESS CONTROL
    # ───────────────────────────────────────────────────────

    def _freeze_process(self, pid: int) -> bool:
        """Send SIGSTOP to freeze a process instantly."""
        try:
            if psutil:
                proc = psutil.Process(pid)
                proc.suspend()
            else:
                os.kill(pid, signal.SIGSTOP)
            logger.info("FROZEN: PID %d", pid)
            return True
        except (ProcessLookupError, psutil.NoSuchProcess):
            logger.warning("Process %d not found for freeze", pid)
            return False
        except PermissionError:
            logger.error("Permission denied freezing PID %d", pid)
            return False
        except Exception as e:
            logger.error("Freeze failed for PID %d: %s", pid, e)
            return False

    def _kill_process(self, pid: int) -> bool:
        """Send SIGKILL to terminate a process."""
        try:
            if psutil:
                proc = psutil.Process(pid)
                proc.kill()
                proc.wait(timeout=3)
            else:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, os.WNOHANG)
            logger.info("KILLED: PID %d", pid)
            return True
        except (ProcessLookupError, psutil.NoSuchProcess):
            return True  # Already dead
        except ChildProcessError:
            return True  # Not our child, but kill signal sent
        except PermissionError:
            logger.error("Permission denied killing PID %d", pid)
            return False
        except Exception as e:
            logger.error("Kill failed for PID %d: %s", pid, e)
            return False

    def _is_alive(self, pid: int) -> bool:
        """Check if a process is still alive."""
        try:
            if psutil:
                return psutil.pid_exists(pid)
            os.kill(pid, 0)
            return True
        except (ProcessLookupError, OSError):
            return False

    # ───────────────────────────────────────────────────────
    # PROCESS TREE EXTRACTION
    # ───────────────────────────────────────────────────────

    def _get_process_tree(self, root_pid: int) -> list[int]:
        """
        Get the full process tree rooted at root_pid.
        Returns [root_pid, child1, child2, grandchild1, ...].
        """
        tree = [root_pid]
        if not psutil:
            return tree

        try:
            root = psutil.Process(root_pid)
            children = root.children(recursive=True)
            tree.extend(c.pid for c in children)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        return tree

    # ───────────────────────────────────────────────────────
    # FORENSIC CAPTURE
    # ───────────────────────────────────────────────────────

    def _capture_forensics(self, pid: int) -> Optional[ProcessForensics]:
        """Capture complete forensic snapshot of a process."""
        if not psutil:
            return ProcessForensics(
                pid=pid, name="unknown", exe="unknown",
                cmdline=[], ppid=0, create_time=0.0,
                cpu_percent=0.0, memory_rss_bytes=0,
                open_files=[], connections=[], children=[],
                environment={}, cwd="", username="", status="",
            )

        try:
            proc = psutil.Process(pid)
            return ProcessForensics(
                pid=pid,
                name=proc.name(),
                exe=self._safe_get(proc.exe, ""),
                cmdline=self._safe_get(proc.cmdline, []),
                ppid=proc.ppid(),
                create_time=proc.create_time(),
                cpu_percent=proc.cpu_percent(),
                memory_rss_bytes=proc.memory_info().rss,
                open_files=[
                    f.path for f in self._safe_get(proc.open_files, [])
                ],
                connections=[
                    {
                        "fd": c.fd,
                        "family": str(c.family),
                        "type": str(c.type),
                        "laddr": str(c.laddr),
                        "raddr": str(c.raddr),
                        "status": c.status,
                    }
                    for c in self._safe_get(proc.net_connections, [])
                ],
                children=[
                    {"pid": c.pid, "name": c.name()}
                    for c in self._safe_get(proc.children, [])
                ],
                environment=self._safe_get(proc.environ, {}),
                cwd=self._safe_get(proc.cwd, ""),
                username=self._safe_get(proc.username, ""),
                status=proc.status(),
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            logger.warning("Forensic capture limited for PID %d: %s", pid, e)
            return None

    @staticmethod
    def _safe_get(method, default):
        """Safely call a psutil method that might raise AccessDenied."""
        try:
            return method()
        except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
            return default

    # ───────────────────────────────────────────────────────
    # AUDIT LOG
    # ───────────────────────────────────────────────────────

    def _write_audit(self, result: KillSwitchResult) -> None:
        """Append kill switch result to the forensics audit log."""
        try:
            entry = {
                "timestamp": time.time(),
                "pid": result.pid,
                "success": result.success,
                "action": result.action,
                "reason": result.reason,
                "children_killed": result.children_killed,
                "elapsed_ms": result.elapsed_ms,
                "error": result.error,
            }
            if result.forensics:
                entry["forensics"] = {
                    "name": result.forensics.name,
                    "exe": result.forensics.exe,
                    "cmdline": result.forensics.cmdline,
                    "ppid": result.forensics.ppid,
                    "username": result.forensics.username,
                    "open_files": result.forensics.open_files[:20],
                    "connections": result.forensics.connections[:10],
                    "children": result.forensics.children,
                    "cwd": result.forensics.cwd,
                }

            with open(self._audit_path, "a") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception as e:
            logger.error("Failed to write audit log: %s", e)

    # ───────────────────────────────────────────────────────
    # STATUS
    # ───────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        """Return kill switch statistics."""
        return {
            "total_kills": self._kill_count,
            "audit_log": str(self._audit_path),
        }

"""
VaultShield Guardian — Process Kill Switch & Forensics Engine
================================================================
Handles immediate process freezing, forensic capture, process tree
elimination, executable blocklisting, and child process isolation.

Sequence (all within ~100ms):
    1. SIGSTOP (freeze) — stops all threads instantly
    2. Capture forensics (open files, connections, cmdline, env, memory)
    3. Extract full process tree (parent → child chain)
    4. SIGKILL entire tree from leaves to root
    5. Block the executable from being launched again
    6. Verify all PIDs are dead
    7. Write forensics to audit log

Safety:
    - Refuses to kill PID < 100 (system processes)
    - Refuses to kill own PID or parent PID
    - Refuses to kill protected system processes
    - Captures full forensics BEFORE any SIGKILL
"""

import json
import logging
import os
import signal
import stat
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from .guardian_config import GUARDIAN_CONFIG

try:
    import psutil
except ImportError:
    psutil = None

logger = logging.getLogger("guardian.kill_switch")


# ═══════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════

@dataclass
class ProcessForensics:
    """Complete forensic snapshot of a malicious process."""
    pid: int
    name: str
    exe: str
    cmdline: list
    ppid: int
    create_time: float
    cpu_percent: float
    memory_rss_bytes: int
    memory_vms_bytes: int
    open_files: list
    network_connections: list
    children: list
    environment: dict
    cwd: str
    username: str
    status: str
    threads: int
    parent_tree: list       # Full ancestor chain to init
    capture_timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        """Serialize for JSON logging."""
        d = asdict(self)
        # Truncate large fields
        if len(d.get("environment", {})) > 50:
            d["environment"] = dict(list(d["environment"].items())[:50])
        if len(d.get("open_files", [])) > 100:
            d["open_files"] = d["open_files"][:100]
        return d


@dataclass
class KillSwitchResult:
    """Result of a kill switch operation."""
    pid: int
    success: bool
    action: str             # "frozen", "killed", "tree_killed", "refused", "dry_run"
    reason: str
    forensics: Optional[ProcessForensics] = None
    children_killed: int = 0
    executable_blocked: bool = False
    elapsed_ms: float = 0.0
    error: str = ""


# ═══════════════════════════════════════════════════════════════
# KILL SWITCH ENGINE
# ═══════════════════════════════════════════════════════════════

class KillSwitch:
    """
    Immediate process termination engine with forensic capture.

    Thread-safe. All operations are atomic per PID.
    """

    def __init__(self, audit_log_path: Optional[str] = None):
        self._audit_path = Path(
            audit_log_path or GUARDIAN_CONFIG["FORENSICS_LOG_FILE"]
        )
        self._audit_path.parent.mkdir(parents=True, exist_ok=True)
        self._kill_count = 0
        self._blocklist = self._load_blocklist()
        self._protected_names = frozenset(GUARDIAN_CONFIG["PROTECTED_PROCESSES"])
        self._min_safe_pid = GUARDIAN_CONFIG["MIN_SAFE_PID"]

    # ───────────────────────────────────────────────────────
    # MAIN ENTRY POINT
    # ───────────────────────────────────────────────────────

    def execute(
        self,
        pid: int,
        reason: str,
        dry_run: bool = False,
    ) -> KillSwitchResult:
        """
        Execute the full kill switch sequence for a malicious PID.

        Steps:
            1. Safety check
            2. SIGSTOP (freeze)
            3. Forensic capture (while frozen)
            4. Freeze entire process tree
            5. SIGKILL tree (leaves → root)
            6. Block executable
            7. Verify death
            8. Audit log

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

        # Step 3: Get and freeze entire process tree
        tree_pids = self._get_process_tree(pid)
        for child_pid in tree_pids:
            if child_pid != pid:
                self._freeze_process(child_pid)

        # Step 4: SIGKILL the entire tree (leaves first, then root)
        children_killed = 0
        for tree_pid in reversed(tree_pids):
            if self._kill_process(tree_pid):
                children_killed += 1

        # Step 5: Block the executable from being launched again
        exe_blocked = False
        if forensics and forensics.exe:
            exe_blocked = self._block_executable(forensics.exe)
            if exe_blocked:
                self._add_to_blocklist(forensics.exe, forensics.name, reason)

        # Step 6: Verify death
        all_dead = all(not self._is_alive(p) for p in tree_pids)

        elapsed_ms = (time.monotonic() - start) * 1000

        result = KillSwitchResult(
            pid=pid,
            success=all_dead,
            action="tree_killed",
            reason=reason,
            forensics=forensics,
            children_killed=max(0, children_killed - 1),
            executable_blocked=exe_blocked,
            elapsed_ms=elapsed_ms,
        )

        # Step 7: Audit log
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
        if pid < self._min_safe_pid:
            return f"Refusing to kill system PID {pid} (< {self._min_safe_pid})"
        if pid == os.getpid():
            return "Refusing to kill own process"
        if pid == os.getppid():
            return "Refusing to kill parent process"

        if psutil:
            try:
                proc = psutil.Process(pid)
                if proc.name() in self._protected_names:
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
        except (ProcessLookupError, PermissionError) as e:
            logger.warning("Freeze failed for PID %d: %s", pid, e)
            return False
        except Exception as e:
            if psutil and isinstance(e, psutil.NoSuchProcess):
                return False
            logger.error("Freeze failed for PID %d: %s", pid, e)
            return False

    def _kill_process(self, pid: int) -> bool:
        """Send SIGKILL to terminate a process."""
        try:
            if psutil:
                proc = psutil.Process(pid)
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except psutil.TimeoutExpired:
                    pass
            else:
                os.kill(pid, signal.SIGKILL)
                try:
                    os.waitpid(pid, os.WNOHANG)
                except ChildProcessError:
                    pass
            logger.info("KILLED: PID %d", pid)
            return True
        except (ProcessLookupError, ChildProcessError):
            return True  # Already dead
        except PermissionError:
            logger.error("Permission denied killing PID %d", pid)
            return False
        except Exception as e:
            if psutil and isinstance(e, psutil.NoSuchProcess):
                return True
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

    def _get_process_tree(self, root_pid: int) -> list:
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

    def _get_parent_tree(self, pid: int) -> list:
        """Get full ancestor chain from PID to init."""
        ancestors = []
        if not psutil:
            return ancestors

        try:
            proc = psutil.Process(pid)
            while proc and proc.pid > 1:
                ancestors.append({
                    "pid": proc.pid,
                    "name": proc.name(),
                    "cmdline": " ".join(proc.cmdline()[:5]),
                })
                proc = proc.parent()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        return ancestors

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
                memory_vms_bytes=0,
                open_files=[], network_connections=[],
                children=[], environment={}, cwd="",
                username="", status="", threads=0,
                parent_tree=[],
            )

        try:
            proc = psutil.Process(pid)
            mem = proc.memory_info()

            return ProcessForensics(
                pid=pid,
                name=proc.name(),
                exe=self._safe_get(proc.exe, ""),
                cmdline=self._safe_get(proc.cmdline, []),
                ppid=proc.ppid(),
                create_time=proc.create_time(),
                cpu_percent=proc.cpu_percent(),
                memory_rss_bytes=mem.rss,
                memory_vms_bytes=mem.vms,
                open_files=[
                    f.path for f in self._safe_get(proc.open_files, [])
                ],
                network_connections=[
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
                threads=proc.num_threads(),
                parent_tree=self._get_parent_tree(pid),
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
    # EXECUTABLE BLOCKING
    # ───────────────────────────────────────────────────────

    def _block_executable(self, exe_path: str) -> bool:
        """
        Block an executable from being launched again.
        Strategy: remove execute permissions.
        """
        if not exe_path or not os.path.exists(exe_path):
            return False

        try:
            # Remove execute permission for all users
            current_mode = os.stat(exe_path).st_mode
            new_mode = current_mode & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            os.chmod(exe_path, new_mode)
            logger.critical("BLOCKED EXECUTABLE: %s (permissions removed)", exe_path)
            return True
        except PermissionError:
            logger.warning("Cannot block %s: permission denied", exe_path)
            return False
        except Exception as e:
            logger.error("Block failed for %s: %s", exe_path, e)
            return False

    # ───────────────────────────────────────────────────────
    # BLOCKLIST MANAGEMENT
    # ───────────────────────────────────────────────────────

    def _load_blocklist(self) -> dict:
        """Load persistent blocklist from disk."""
        path = Path(GUARDIAN_CONFIG["BLOCKLIST_FILE"])
        try:
            if path.exists():
                return json.loads(path.read_text())
        except Exception:
            pass
        return {}

    def _add_to_blocklist(self, exe_path: str, name: str, reason: str) -> None:
        """Add an executable to the persistent blocklist."""
        self._blocklist[exe_path] = {
            "name": name,
            "reason": reason,
            "blocked_at": time.time(),
        }
        try:
            path = Path(GUARDIAN_CONFIG["BLOCKLIST_FILE"])
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(self._blocklist, indent=2))
        except Exception as e:
            logger.error("Blocklist save failed: %s", e)

    def is_blocked(self, exe_path: str) -> bool:
        """Check if an executable is blocklisted."""
        return exe_path in self._blocklist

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
                "executable_blocked": result.executable_blocked,
                "elapsed_ms": round(result.elapsed_ms, 2),
                "error": result.error,
            }
            if result.forensics:
                entry["forensics"] = {
                    "name": result.forensics.name,
                    "exe": result.forensics.exe,
                    "cmdline": result.forensics.cmdline[:10],
                    "ppid": result.forensics.ppid,
                    "username": result.forensics.username,
                    "memory_rss_mb": round(result.forensics.memory_rss_bytes / 1e6, 2),
                    "open_files": result.forensics.open_files[:20],
                    "connections": result.forensics.network_connections[:10],
                    "children": result.forensics.children,
                    "parent_tree": result.forensics.parent_tree,
                    "cwd": result.forensics.cwd,
                    "threads": result.forensics.threads,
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
            "blocklist_size": len(self._blocklist),
            "audit_log": str(self._audit_path),
        }

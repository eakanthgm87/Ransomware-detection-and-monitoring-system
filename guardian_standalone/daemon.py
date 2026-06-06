"""
VaultShield Guardian — Core Daemon
=====================================
Autonomous 24/7 ransomware monitoring daemon.

Lifecycle:
    1. Load config & initialize subsystems
    2. Pre-scan monitored directories (register clean hashes)
    3. Start P2P network
    4. Start watchdog observers on all paths
    5. Main loop: intercept → detect → kill → recover
    6. On shutdown: flush audit log, stop observers, stop P2P

╔══════════════════════════════════════════════════════════════╗
║  PRIMARY TRIGGER: 10 file extension changes in < 5 seconds  ║
║  by ANY single process → immediate ransomware classification ║
╚══════════════════════════════════════════════════════════════╝
"""

import hashlib
import json
import logging
import os
import signal
import sys
import threading
import time
from collections import defaultdict
from fnmatch import fnmatch
from pathlib import Path
from typing import Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

from .guardian_config import GUARDIAN_CONFIG, ensure_dirs
from .detector import FileEvent, RansomwareDetector, ThreatVerdict
from .kill_switch import KillSwitch
from .recovery import RecoveryEngine
from .p2p_network import P2PNetwork

logger = logging.getLogger("guardian.daemon")

try:
    import psutil
except ImportError:
    psutil = None


# ═══════════════════════════════════════════════════════════════
# WATCHDOG EVENT HANDLER
# ═══════════════════════════════════════════════════════════════

class GuardianEventHandler(FileSystemEventHandler):
    """Intercepts ALL file operations and routes to the daemon."""

    def __init__(self, daemon: "GuardianDaemon"):
        super().__init__()
        self._daemon = daemon
        self._ignored = set(GUARDIAN_CONFIG["IGNORE_PATTERNS"])

    def _should_ignore(self, path: str) -> bool:
        name = os.path.basename(path)
        return any(fnmatch(name, p) for p in self._ignored)

    def on_modified(self, event: FileSystemEvent):
        if not event.is_directory and not self._should_ignore(event.src_path):
            self._daemon._on_file_event(event.src_path, "write")

    def on_created(self, event: FileSystemEvent):
        if not event.is_directory and not self._should_ignore(event.src_path):
            self._daemon._on_file_event(event.src_path, "create")

    def on_moved(self, event: FileSystemEvent):
        if not event.is_directory:
            self._daemon._on_file_rename(
                getattr(event, 'src_path', ''),
                event.dest_path,
            )

    def on_deleted(self, event: FileSystemEvent):
        if not event.is_directory:
            self._daemon._on_file_event(event.src_path, "delete")


# ═══════════════════════════════════════════════════════════════
# GUARDIAN DAEMON
# ═══════════════════════════════════════════════════════════════

class GuardianDaemon:
    """
    Autonomous 24/7 ransomware guardian daemon.

    Coordinates:
        - Watchdog (inotify/FSEvents/kqueue) for file monitoring
        - RansomwareDetector for threat analysis
        - KillSwitch for process termination + forensics
        - P2PNetwork for content-addressed file backup
        - RecoveryEngine for automated file restoration
    """

    def __init__(
        self,
        monitored_paths: Optional[list] = None,
        p2p_port: Optional[int] = None,
        dry_run: bool = False,
    ):
        ensure_dirs()

        # Override config from constructor
        if monitored_paths:
            GUARDIAN_CONFIG["MONITORED_PATHS"] = monitored_paths
        if p2p_port:
            GUARDIAN_CONFIG["P2P_PORT"] = p2p_port
        if dry_run:
            GUARDIAN_CONFIG["DRY_RUN"] = True

        self._dry_run = GUARDIAN_CONFIG["DRY_RUN"]
        self._monitored_paths = GUARDIAN_CONFIG["MONITORED_PATHS"]
        self._allowlist = set(GUARDIAN_CONFIG["ALLOWLISTED_PROCESSES"])
        self._running = False
        self._start_time = 0.0
        self._shutdown_event = threading.Event()

        # Subsystems
        self._observer = Observer()
        self._handler = GuardianEventHandler(self)
        self._detector = RansomwareDetector()
        self._kill_switch = KillSwitch()
        self._p2p = P2PNetwork(
            port=GUARDIAN_CONFIG["P2P_PORT"],
            local_mode=True,
        )
        self._recovery = RecoveryEngine(p2p_network=self._p2p)

        # Wire threat callback
        self._detector.add_threat_callback(self._handle_threat)

        # Audit log
        self._audit_path = Path(GUARDIAN_CONFIG["AUDIT_LOG_FILE"])
        self._audit_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_hmac_key = hashlib.blake2b(
            os.urandom(32), digest_size=16
        ).digest()

        # Stats
        self._stats = {
            "events_intercepted": 0,
            "threats_detected": 0,
            "processes_killed": 0,
            "files_recovered": 0,
            "uptime_seconds": 0,
        }

    # ───────────────────────────────────────────────────────
    # LIFECYCLE
    # ───────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the 24/7 monitoring daemon."""
        if self._running:
            logger.warning("Guardian daemon already running")
            return

        logger.critical("═══ VAULTSHIELD GUARDIAN STARTING ═══")
        self._running = True
        self._start_time = time.time()

        # 1. Pre-scan monitored directories
        self._prescan_directories()

        # 2. Start P2P network
        try:
            self._p2p.start()
        except Exception as e:
            logger.warning("P2P network start failed: %s", e)

        # 3. Schedule monitored directories with watchdog
        for dir_path in self._monitored_paths:
            p = Path(dir_path)
            if p.is_dir():
                self._observer.schedule(
                    self._handler, str(p),
                    recursive=GUARDIAN_CONFIG["RECURSIVE_MONITORING"],
                )
                logger.info(
                    "MONITORING: %s (recursive=%s)",
                    p, GUARDIAN_CONFIG["RECURSIVE_MONITORING"],
                )
            else:
                logger.warning("Directory not found: %s", dir_path)

        # 4. Start watchdog observer
        self._observer.start()

        # 5. Write PID file
        self._write_pid_file()

        logger.critical(
            "═══ GUARDIAN ACTIVE — Monitoring %d paths, P2P port %d ═══",
            len(self._monitored_paths),
            GUARDIAN_CONFIG["P2P_PORT"],
        )

    def stop(self) -> None:
        """Gracefully stop the daemon."""
        self._running = False
        self._shutdown_event.set()

        self._observer.stop()
        try:
            self._observer.join(timeout=5)
        except Exception:
            pass

        self._p2p.stop()
        self._remove_pid_file()

        uptime = time.time() - self._start_time if self._start_time else 0
        logger.critical("═══ GUARDIAN STOPPED (uptime: %.0fs) ═══", uptime)

    def run_forever(self) -> None:
        """Block and run until SIGINT/SIGTERM. For daemon/systemd usage."""
        self.start()

        def _handle_signal(signum, frame):
            logger.info("Signal %d received, shutting down...", signum)
            self._shutdown_event.set()

        try:
            signal.signal(signal.SIGINT, _handle_signal)
            signal.signal(signal.SIGTERM, _handle_signal)
        except ValueError:
            pass  # Can't set signals outside main thread

        try:
            while self._running and not self._shutdown_event.is_set():
                self._shutdown_event.wait(timeout=1.0)
                self._stats["uptime_seconds"] = time.time() - self._start_time
        finally:
            self.stop()

    # ───────────────────────────────────────────────────────
    # PRE-SCANNING
    # ───────────────────────────────────────────────────────

    def _prescan_directories(self) -> None:
        """Pre-scan all monitored directories to register clean file hashes."""
        for dir_path in self._monitored_paths:
            p = Path(dir_path)
            if p.is_dir():
                logger.info("Pre-scanning: %s", dir_path)
                result = self._p2p.prescan_directory(dir_path)
                logger.info(
                    "Pre-scan complete: %s — %d files stored, %d registry entries",
                    dir_path,
                    result.get("files_stored", 0),
                    result.get("registry_entries", 0),
                )

                # Also create local snapshots
                snap_result = self._recovery.snapshot_directory(dir_path)
                logger.info(
                    "Snapshots: %s — %d created",
                    dir_path, snap_result.get("snapshots_created", 0),
                )

    # ───────────────────────────────────────────────────────
    # EVENT HANDLERS
    # ───────────────────────────────────────────────────────

    def _on_file_event(self, file_path: str, operation: str) -> None:
        """Handle a file write/create/delete event."""
        self._stats["events_intercepted"] += 1

        pid, proc_name = self._resolve_pid(file_path)

        # Check allowlist
        if proc_name.lower() in self._allowlist:
            return

        # Compute entropy for writes
        entropy = 0.0
        if operation in ("write", "create"):
            entropy = RansomwareDetector.compute_file_entropy(file_path)

        event = FileEvent(
            timestamp=time.time(),
            pid=pid,
            process_name=proc_name,
            file_path=file_path,
            operation=operation,
            entropy=entropy,
        )

        self._detector.ingest_event(event)
        self._audit_event(pid, proc_name, file_path, operation)

    def _on_file_rename(self, src_path: str, dest_path: str) -> None:
        """Handle a file rename/move event — key for extension change detection."""
        self._stats["events_intercepted"] += 1

        pid, proc_name = self._resolve_pid(dest_path)

        if proc_name.lower() in self._allowlist:
            return

        # Extract extensions
        old_ext = os.path.splitext(src_path)[1].lower() if src_path else ""
        new_ext = os.path.splitext(dest_path)[1].lower()

        event = FileEvent(
            timestamp=time.time(),
            pid=pid,
            process_name=proc_name,
            file_path=dest_path,
            operation="rename",
            old_extension=old_ext,
            new_extension=new_ext,
        )

        self._detector.ingest_event(event)
        self._audit_event(pid, proc_name, dest_path, f"rename:{old_ext}→{new_ext}")

    # ───────────────────────────────────────────────────────
    # THREAT RESPONSE
    # ───────────────────────────────────────────────────────

    def _handle_threat(self, verdict: ThreatVerdict) -> None:
        """Execute full threat response: kill → recover → log."""
        self._stats["threats_detected"] += 1

        logger.critical(
            "╔═══════════════════════════════════════════════════╗\n"
            "║  RANSOMWARE DETECTED — %s\n"
            "║  PID: %d | Process: %s | Confidence: %.2f\n"
            "║  Trigger: %s\n"
            "║  Affected files: %d\n"
            "╚═══════════════════════════════════════════════════╝",
            verdict.reason,
            verdict.pid, verdict.process_name, verdict.confidence,
            verdict.trigger,
            len(verdict.affected_files),
        )

        # 1. Kill the process
        if GUARDIAN_CONFIG["KILL_SWITCH_ENABLED"]:
            kill_result = self._kill_switch.execute(
                verdict.pid,
                reason=f"Guardian: {verdict.reason}",
                dry_run=self._dry_run,
            )

            if kill_result.success:
                self._stats["processes_killed"] += 1
                logger.critical(
                    "KILL SWITCH: PID %d (%s) — %s in %.1fms "
                    "(children: %d, exe blocked: %s)",
                    verdict.pid, verdict.process_name,
                    kill_result.action, kill_result.elapsed_ms,
                    kill_result.children_killed,
                    kill_result.executable_blocked,
                )

                # Log forensics
                if kill_result.forensics:
                    logger.info(
                        "FORENSICS: exe=%s cmdline=%s ppid=%d user=%s "
                        "open_files=%d connections=%d mem_rss=%dMB",
                        kill_result.forensics.exe,
                        " ".join(kill_result.forensics.cmdline[:3]),
                        kill_result.forensics.ppid,
                        kill_result.forensics.username,
                        len(kill_result.forensics.open_files),
                        len(kill_result.forensics.network_connections),
                        kill_result.forensics.memory_rss_bytes // (1024 * 1024),
                    )
            else:
                logger.error(
                    "KILL SWITCH FAILED: PID %d — %s",
                    verdict.pid, kill_result.error,
                )

        # 2. Recover affected files
        affected = verdict.affected_files
        if affected:
            report = self._recovery.recover_from_attack(
                affected_files=affected,
                trigger_pid=verdict.pid,
                trigger_reason=verdict.reason,
                dry_run=self._dry_run,
            )
            self._stats["files_recovered"] += report.recovered
            logger.critical(
                "RECOVERY: %d/%d files restored (%.1fs) — sources: %s",
                report.recovered, report.total_files,
                report.elapsed_seconds, report.sources_used,
            )

        # 3. Clean up PID tracking
        self._detector.clear_pid(verdict.pid)

    # ───────────────────────────────────────────────────────
    # PID RESOLUTION
    # ───────────────────────────────────────────────────────

    def _resolve_pid(self, file_path: str) -> tuple:
        """Attempt to resolve which PID is operating on a file."""
        return RansomwareDetector.resolve_pid_for_file(file_path)

    # ───────────────────────────────────────────────────────
    # AUDIT LOG
    # ───────────────────────────────────────────────────────

    def _audit_event(self, pid: int, proc: str, path: str, op: str) -> None:
        """Write event to JSONL audit log with HMAC signature."""
        try:
            payload = {
                "t": time.time(),
                "pid": pid,
                "proc": proc,
                "path": path,
                "op": op,
            }
            raw = json.dumps(payload, sort_keys=True)
            sig = hashlib.blake2b(
                raw.encode(), key=self._audit_hmac_key, digest_size=16
            ).hexdigest()
            payload["hmac"] = sig
            with open(self._audit_path, "a") as f:
                f.write(json.dumps(payload) + "\n")
        except Exception:
            pass

    # ───────────────────────────────────────────────────────
    # PID FILE
    # ───────────────────────────────────────────────────────

    def _write_pid_file(self) -> None:
        try:
            pid_path = Path(GUARDIAN_CONFIG["PID_FILE"])
            pid_path.parent.mkdir(parents=True, exist_ok=True)
            pid_path.write_text(str(os.getpid()))
        except Exception:
            pass

    def _remove_pid_file(self) -> None:
        try:
            pid_path = Path(GUARDIAN_CONFIG["PID_FILE"])
            if pid_path.exists():
                pid_path.unlink()
        except Exception:
            pass

    # ───────────────────────────────────────────────────────
    # STATUS
    # ───────────────────────────────────────────────────────

    def get_status(self) -> dict:
        self._stats["uptime_seconds"] = (
            time.time() - self._start_time if self._start_time else 0
        )
        return {
            "running": self._running,
            "pid": os.getpid(),
            "dry_run": self._dry_run,
            "config": {
                "monitored_paths": self._monitored_paths,
                "extension_change_threshold": GUARDIAN_CONFIG["EXTENSION_CHANGE_THRESHOLD"],
                "extension_change_window": GUARDIAN_CONFIG["EXTENSION_CHANGE_WINDOW_SECONDS"],
                "entropy_threshold": GUARDIAN_CONFIG["HIGH_ENTROPY_THRESHOLD"],
                "p2p_port": GUARDIAN_CONFIG["P2P_PORT"],
            },
            "stats": dict(self._stats),
            "detection": self._detector.get_all_stats(),
            "kill_switch": self._kill_switch.get_stats(),
            "recovery": self._recovery.get_stats(),
            "p2p": self._p2p.get_status(),
        }

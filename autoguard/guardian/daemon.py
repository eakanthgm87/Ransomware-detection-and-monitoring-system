"""
VaultShield AutoGuard — Guardian Daemon
=========================================
The main daemon that ties everything together:

  1. Starts P2P preemptive backup of the protected directory
  2. Launches watchdog observer for real-time file monitoring
  3. Feeds file events into the RansomwareDetector
  4. On threat detection → KillSwitch → RecoveryEngine
  5. Runs continuously as a daemon (24/7)

Fully automatic — only requires `guardian scan <path>` to start.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import os
import signal
import sys
import threading
import time
from pathlib import Path
from typing import Optional

from watchdog.events import (
    FileSystemEvent,
    FileSystemEventHandler,
    FileCreatedEvent,
    FileModifiedEvent,
    FileMovedEvent,
    FileDeletedEvent,
)
from watchdog.observers import Observer

from .config import CONFIG
from .detector import RansomwareDetector, FileEvent, ThreatEvent
from .kill_switch import KillSwitch
from .p2p_backup import P2PBackupStore
from .recovery import RecoveryEngine

logger = logging.getLogger("guardian.daemon")


# ═══════════════════════════════════════════════════════════════
# WATCHDOG EVENT HANDLER
# ═══════════════════════════════════════════════════════════════

class GuardianEventHandler(FileSystemEventHandler):
    """
    Captures ALL file events from watchdog and feeds them
    into the ransomware detector.
    """

    def __init__(self, detector: RansomwareDetector, p2p: P2PBackupStore):
        super().__init__()
        self._detector = detector
        self._p2p = p2p
        self._event_count = 0

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._handle(event.src_path, "created")

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._handle(event.src_path, "modified")

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._handle(event.dest_path, "moved", old_path=event.src_path)

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._handle(event.src_path, "deleted")

    def _handle(self, path: str, event_type: str, old_path: str = "") -> None:
        """Feed event into the detector."""
        self._event_count += 1

        # Resolve PID that owns this file operation
        pid, proc_name = self._detector.resolve_pid(path)

        # Compute entropy for write operations
        entropy = 0.0
        if event_type in ("created", "modified") and os.path.isfile(path):
            try:
                data = Path(path).read_bytes()[:8192]
                entropy = self._detector.compute_entropy(data)
            except OSError:
                pass

        event = FileEvent(
            file_path=path,
            event_type=event_type,
            pid=pid,
            process_name=proc_name,
            timestamp=time.time(),
            entropy=entropy,
            old_path=old_path,
        )

        # Feed into detector (may return a ThreatEvent)
        self._detector.ingest(event)


# ═══════════════════════════════════════════════════════════════
# GUARDIAN DAEMON
# ═══════════════════════════════════════════════════════════════

class GuardianDaemon:
    """
    Main daemon process.  Coordinates all subsystems:
      • P2PBackupStore  — preemptive backup
      • RansomwareDetector — real-time detection
      • KillSwitch — process termination
      • RecoveryEngine — automatic file restoration

    Lifecycle: init → start → (runs forever) → stop
    """

    def __init__(self, protected_path: str):
        self._protected_path = str(Path(protected_path).resolve())
        self._running = False
        self._start_time = 0.0
        self._observer: Optional[Observer] = None
        self._shutdown_event = threading.Event()

        # ── Initialize subsystems ─────────────────────────────
        self._p2p = P2PBackupStore()
        self._detector = RansomwareDetector()
        self._kill_switch = KillSwitch()
        self._recovery = RecoveryEngine(self._p2p)

        # Register threat callback
        self._detector.on_threat(self._on_threat_detected)

        # Stats
        self._threats_handled = 0
        self._recoveries_completed = 0

    # ─── Lifecycle ────────────────────────────────────────────

    def start(self) -> None:
        """Start the daemon: backup → monitor → detect → respond."""
        self._start_time = time.time()
        self._running = True

        self._print_banner()
        self._setup_logging()

        # ── Phase 1: Preemptive P2P backup ────────────────────
        logger.critical(
            "\n🛡️  PHASE 1: Preemptive P2P backup of %s",
            self._protected_path,
        )
        backup_result = self._p2p.backup_directory(self._protected_path)
        logger.info("P2P backup result: %s", json.dumps(backup_result, indent=2))

        # ── Phase 2: Start continuous monitoring ──────────────
        logger.critical(
            "\n👁️  PHASE 2: Starting real-time file monitoring..."
        )
        self._start_watcher()

        # ── Phase 3: Write PID file ───────────────────────────
        self._write_pid()

        logger.critical(
            "\n"
            "╔══════════════════════════════════════════════════════╗\n"
            "║  ✅ AUTOGUARD ACTIVE — Full protection enabled       \n"
            "║                                                      \n"
            "║  Protected: %s\n"
            "║  Files backed up: %d\n"
            "║  Detection: %d–%d files in %.1fs window\n"
            "║  Kill switch: %s\n"
            "║                                                      \n"
            "║  Press Ctrl+C to stop                                \n"
            "╚══════════════════════════════════════════════════════╝",
            self._protected_path,
            backup_result.get("stored", 0),
            CONFIG["file_count_threshold_min"],
            CONFIG["file_count_threshold_max"],
            CONFIG["detection_window_seconds"],
            "ARMED" if CONFIG["kill_enabled"] else "DISABLED",
        )

    def run_forever(self) -> None:
        """Block until SIGINT/SIGTERM."""
        self.start()

        def _handle_signal(signum, frame):
            logger.info("Signal %d received, shutting down...", signum)
            self._shutdown_event.set()

        signal.signal(signal.SIGINT, _handle_signal)
        signal.signal(signal.SIGTERM, _handle_signal)

        try:
            while self._running and not self._shutdown_event.is_set():
                self._shutdown_event.wait(timeout=1.0)
        finally:
            self.stop()

    def stop(self) -> None:
        """Gracefully stop the daemon."""
        self._running = False
        if self._observer:
            self._observer.stop()
            self._observer.join(timeout=5)
        self._remove_pid()

        uptime = time.time() - self._start_time
        logger.critical(
            "\n"
            "╔══════════════════════════════════════════════════════╗\n"
            "║  🛑 AUTOGUARD STOPPED                                \n"
            "║  Uptime: %.0f seconds                               \n"
            "║  Threats handled: %d                                \n"
            "║  Recoveries: %d                                     \n"
            "╚══════════════════════════════════════════════════════╝",
            uptime, self._threats_handled, self._recoveries_completed,
        )

    # ─── Watchdog setup ───────────────────────────────────────

    def _start_watcher(self) -> None:
        """Start the watchdog observer on the protected directory."""
        handler = GuardianEventHandler(self._detector, self._p2p)
        self._observer = Observer()
        self._observer.schedule(
            handler,
            self._protected_path,
            recursive=CONFIG.get("watchdog_recursive", True),
        )
        self._observer.start()
        logger.info("Watchdog observer started on: %s", self._protected_path)

    # ─── Threat response (fully automatic) ────────────────────

    def _on_threat_detected(self, threat: ThreatEvent) -> None:
        """
        Called automatically when the detector identifies ransomware.
        Executes the full response pipeline:
          1. Display affected files
          2. Kill the process
          3. Recover from P2P mesh
        """
        self._threats_handled += 1

        # ── Display affected files ────────────────────────────
        logger.critical(
            "\n"
            "🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨\n"
            "  RANSOMWARE DETECTED!\n"
            "  %s\n"
            "\n"
            "  Process: %s (PID %d)\n"
            "  Confidence: %.0f%%\n"
            "  Cmdline: %s\n"
            "\n"
            "  AFFECTED FILES (%d):\n%s\n"
            "🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨🚨",
            threat.reason,
            threat.process_name, threat.pid,
            threat.confidence * 100,
            threat.cmdline or "N/A",
            len(threat.affected_files),
            "\n".join(f"    • {f}" for f in threat.affected_files),
        )

        # ── Kill the process ──────────────────────────────────
        if CONFIG.get("kill_enabled", True):
            logger.critical("  ⚡ Executing kill switch on PID %d...", threat.pid)
            kill_result = self._kill_switch.execute(
                threat.pid,
                reason=threat.reason,
                dry_run=CONFIG.get("dry_run", False),
            )
            logger.critical(
                "  Kill result: %s (%.1fms) — children killed: %d",
                kill_result.action, kill_result.elapsed_ms,
                kill_result.children_killed,
            )

        # ── Automatic recovery from P2P mesh ──────────────────
        logger.critical("  🔄 Starting automatic recovery from P2P mesh...")
        report = self._recovery.recover(threat)
        self._recoveries_completed += 1

        logger.critical(
            "  Recovery complete: %d/%d files restored (%.1f%% success)",
            report.recovered, report.total_affected,
            (report.recovered / max(report.total_affected, 1)) * 100,
        )

    # ─── Logging setup ────────────────────────────────────────

    @staticmethod
    def _setup_logging() -> None:
        """Configure structured logging to file + console."""
        root = logging.getLogger()
        root.setLevel(logging.DEBUG)

        # Remove existing handlers
        root.handlers.clear()

        # File handler — detailed
        log_file = CONFIG.get("log_file", "logs/guardian.log")
        Path(log_file).parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=10*1024*1024, backupCount=5,
        )
        fh.setLevel(logging.DEBUG)
        fh.setFormatter(logging.Formatter(
            "[%(asctime)s] %(levelname)-8s %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        ))
        root.addHandler(fh)

        # Console handler — important events only
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(getattr(logging, CONFIG.get("console_log_level", "INFO")))
        ch.setFormatter(logging.Formatter(
            "%(asctime)s │ %(levelname)-8s │ %(message)s",
            datefmt="%H:%M:%S",
        ))
        root.addHandler(ch)

    # ─── PID file ─────────────────────────────────────────────

    @staticmethod
    def _write_pid() -> None:
        try:
            from .config import PID_FILE
            PID_FILE.write_text(str(os.getpid()))
        except Exception:
            pass

    @staticmethod
    def _remove_pid() -> None:
        try:
            from .config import PID_FILE
            PID_FILE.unlink(missing_ok=True)
        except Exception:
            pass

    # ─── Banner ───────────────────────────────────────────────

    @staticmethod
    def _print_banner() -> None:
        banner = r"""
╔══════════════════════════════════════════════════════════════╗
║                                                              ║
║   ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗                 ║
║   ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝                 ║
║   ██║   ██║███████║██║   ██║██║     ██║                     ║
║   ╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║                     ║
║    ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║                     ║
║     ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝                   ║
║                                                              ║
║   ███████╗██╗  ██╗██╗███████╗██╗     ██████╗                ║
║   ██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗               ║
║   ███████╗███████║██║█████╗  ██║     ██║  ██║               ║
║   ╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║               ║
║   ███████║██║  ██║██║███████╗███████╗██████╔╝               ║
║   ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝              ║
║                                                              ║
║          A U T O G U A R D   v2.0.0                         ║
║     Autonomous Ransomware Defense System                     ║
║                                                              ║
╚══════════════════════════════════════════════════════════════╝
"""
        print(banner)

    # ─── Status ───────────────────────────────────────────────

    @property
    def status(self) -> dict:
        return {
            "running": self._running,
            "protected_path": self._protected_path,
            "uptime_seconds": time.time() - self._start_time if self._running else 0,
            "threats_handled": self._threats_handled,
            "recoveries_completed": self._recoveries_completed,
            "detector": self._detector.stats,
            "kill_switch": self._kill_switch.stats,
            "p2p": self._p2p.stats,
            "recovery": self._recovery.stats,
        }

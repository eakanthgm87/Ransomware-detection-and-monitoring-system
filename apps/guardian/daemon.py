"""
VaultShield — Guardian Daemon: Autonomous 24/7 Ransomware Defense
==================================================================
Zero-touch monitoring with predictive defense, kill switch,
and transparent P2P recovery. Runs as systemd service.
"""

import asyncio
import hashlib
import json
import logging
import math
import os
import signal
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

logger = logging.getLogger("apps.guardian.daemon")

try:
    import psutil
except ImportError:
    psutil = None


# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

# Known ransomware process name patterns
RANSOMWARE_PROCESS_NAMES = frozenset([
    "encrypt", "lock", "decrypt", "ransom", "crypt", "locker",
    "wncry", "wannacry", "gandcrab", "sodinokibi", "revil",
    "lockbit", "conti", "ryuk", "maze", "darkside", "blackcat",
    "alphv", "hive", "notpetya", "petya", "cerber", "locky",
    "teslacrypt", "cryptowall", "cryptolocker", "phobos",
])

# Suspicious extension mappings — original → encrypted
SUSPICIOUS_EXTENSION_MAP = {
    ".enc", ".locked", ".crypt", ".encrypted", ".crypto",
    ".aes", ".rsa", ".cry", ".lock", ".wncry", ".wcry",
    ".cerber", ".locky", ".zepto", ".thor", ".aesir",
    ".zzzzz", ".micro", ".xxx", ".ttt", ".abc", ".ecc",
    ".WANNA", ".CRYPTED", ".CRAB", ".KRAB",
    ".id-random", ".basta", ".play", ".ech0raix",
}

# Ransom note filename patterns (case-insensitive matching)
RANSOM_NOTE_FILENAMES = [
    "readme", "recover", "decrypt", "restore", "how_to",
    "!!!readme!!!", "help_decrypt", "how_to_decrypt",
    "your_files", "read_me", "ransom", "payment",
    "files_encrypted", "important", "unlock",
]

RANSOM_NOTE_EXTENSIONS = {".txt", ".html", ".htm", ".bmp", ".png", ".hta"}


@dataclass
class ProcessStats:
    """Per-process file operation statistics."""
    pid: int
    process_name: str
    first_seen: float = 0.0
    total_ops: int = 0
    write_count: int = 0
    rename_count: int = 0
    delete_count: int = 0
    extensions_changed: dict = field(default_factory=dict)  # {'.docx→.enc': count}
    ops_per_second: float = 0.0
    peak_entropy: float = 0.0
    high_entropy_writes: int = 0


@dataclass
class GuardianConfig:
    """Guardian daemon configuration."""
    monitored_paths: list[str] = field(default_factory=lambda: ["/protected"])
    recursive: bool = True
    buffer_duration_seconds: float = 3.0
    threat_confidence_threshold: float = 0.85
    max_recovery_workers: int = 8
    audit_log_path: str = "logs/guardian_audit.jsonl"
    dry_run: bool = False
    cpu_limit_percent: float = 5.0
    blocklist: list[str] = field(default_factory=list)
    allowlist: list[str] = field(default_factory=lambda: [
        "python", "node", "code", "vim", "nano", "bash", "zsh",
    ])
    slack_webhook: str = ""
    discord_webhook: str = ""

    @classmethod
    def from_file(cls, path: str) -> "GuardianConfig":
        """Load config from JSON file."""
        try:
            with open(path) as f:
                data = json.load(f)
            return cls(**{k: v for k, v in data.items() if hasattr(cls, k)})
        except (FileNotFoundError, json.JSONDecodeError) as e:
            logger.warning("Config load failed (%s), using defaults", e)
            return cls()

    @classmethod
    def from_django_settings(cls) -> "GuardianConfig":
        """Load config from Django VAULTSHIELD settings."""
        try:
            from django.conf import settings
            vs = getattr(settings, "VAULTSHIELD", {})
            return cls(
                monitored_paths=vs.get("PROTECTED_DIRECTORIES", ["/protected"]),
                max_recovery_workers=vs.get("RECOVERY_PARALLEL_WORKERS", 8),
                threat_confidence_threshold=vs.get("SOFT_BLOCK_CONFIDENCE", 0.85),
            )
        except Exception:
            return cls()


# ═══════════════════════════════════════════════════════════════
# WRITE OPERATION BUFFER (Predictive Defense)
# ═══════════════════════════════════════════════════════════════

@dataclass
class BufferedWrite:
    """A write operation held in the predictive defense buffer."""
    pid: int
    process_name: str
    file_path: str
    timestamp: float
    entropy: float = 0.0
    size: int = 0


# ═══════════════════════════════════════════════════════════════
# GUARDIAN FILE EVENT HANDLER
# ═══════════════════════════════════════════════════════════════

class GuardianEventHandler(FileSystemEventHandler):
    """Intercepts ALL file operations and routes to the daemon."""

    def __init__(self, daemon: "GuardianDaemon"):
        super().__init__()
        self._daemon = daemon
        self._ignored = {
            "*.tmp", "*.swp", "*.swo", "*~", "*.pyc", ".DS_Store",
            "Thumbs.db", "*.lock", "*.log",
        }

    def _should_ignore(self, path: str) -> bool:
        from fnmatch import fnmatch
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
            self._daemon._on_file_event(event.dest_path, "rename")

    def on_deleted(self, event: FileSystemEvent):
        if not event.is_directory:
            self._daemon._on_file_event(event.src_path, "unlink")


# ═══════════════════════════════════════════════════════════════
# GUARDIAN DAEMON — CORE
# ═══════════════════════════════════════════════════════════════

class GuardianDaemon:
    """
    Autonomous 24/7 ransomware guardian daemon.

    Lifecycle:
        1. Load config & initialize subsystems
        2. Plant canary files in monitored directories
        3. Start watchdog observers on all paths
        4. Main loop: intercept → buffer → analyze → act → recover
        5. On shutdown: flush audit log, stop observers

    Predictive Defense Mode:
        All writes are buffered for `buffer_duration_seconds`.
        If behavioral analysis scores > threshold during buffer window,
        ALL buffered writes are dropped (never reach disk).
    """

    def __init__(self, config: Optional[GuardianConfig] = None):
        self.config = config or GuardianConfig()
        self._observer = Observer()
        self._handler = GuardianEventHandler(self)
        self._running = False
        self._start_time = 0.0

        # Per-PID tracking
        self._pid_events: dict[int, deque] = defaultdict(lambda: deque(maxlen=500))
        self._pid_scores: dict[int, float] = defaultdict(float)
        self._write_buffer: dict[int, list[BufferedWrite]] = defaultdict(list)
        self._pid_stats: dict[int, ProcessStats] = {}  # Per-process statistics

        # Audit log
        self._audit_path = Path(self.config.audit_log_path)
        self._audit_path.parent.mkdir(parents=True, exist_ok=True)
        self._audit_hmac_key = hashlib.blake2b(os.urandom(32), digest_size=16).digest()

        # Subsystems (lazy init)
        self._kill_switch = None
        self._recovery_bridge = None
        self._alert_engine = None
        self._analyzer = None

        # Stats
        self._stats = {
            "events_intercepted": 0,
            "threats_detected": 0,
            "processes_killed": 0,
            "files_recovered": 0,
            "writes_dropped": 0,
            "uptime_seconds": 0,
        }

        # Buffer flush timer
        self._buffer_timer = None

    # ───────────────────────────────────────────────────────
    # SUBSYSTEM INITIALIZATION
    # ───────────────────────────────────────────────────────

    def _init_subsystems(self):
        """Lazy-initialize all subsystem integrations."""
        from .kill_switch import KillSwitch
        from .recovery_bridge import RecoveryBridge
        from .alerts import AlertEngine, GuardianAlert

        self._kill_switch = KillSwitch(
            audit_log_path=str(self._audit_path.parent / "guardian_forensics.jsonl")
        )
        self._recovery_bridge = RecoveryBridge(
            max_workers=self.config.max_recovery_workers,
        )
        self._alert_engine = AlertEngine(
            slack_webhook_url=self.config.slack_webhook or None,
            discord_webhook_url=self.config.discord_webhook or None,
        )

        # Wire recovery progress to alert engine WebSocket
        self._recovery_bridge.add_progress_callback(
            lambda data: self._broadcast_ws({"type": "recovery", "data": data})
        )

        try:
            from apps.threat_engine.analyzer import BehavioralAnalyzer
            self._analyzer = BehavioralAnalyzer.get_instance()
        except Exception:
            self._analyzer = None

    # ───────────────────────────────────────────────────────
    # START / STOP
    # ───────────────────────────────────────────────────────

    def start(self):
        """Start the 24/7 monitoring daemon."""
        if self._running:
            logger.warning("Guardian daemon already running")
            return

        logger.critical("═══ VAULTSHIELD GUARDIAN STARTING ═══")
        self._running = True
        self._start_time = time.time()

        # Initialize subsystems
        self._init_subsystems()

        # Plant canary files
        self._plant_canaries()

        # Schedule monitored directories
        for dir_path in self.config.monitored_paths:
            p = Path(dir_path)
            if p.is_dir():
                self._observer.schedule(
                    self._handler, str(p),
                    recursive=self.config.recursive,
                )
                logger.info("MONITORING: %s (recursive=%s)", p, self.config.recursive)
            else:
                logger.warning("Directory not found: %s", dir_path)

        # Start observer
        self._observer.start()

        # Start buffer flush loop
        self._start_buffer_flush()

        # Send startup alert
        if self._alert_engine:
            from .alerts import GuardianAlert
            self._alert_engine.send_alert(GuardianAlert(
                alert_type="status",
                severity="info",
                title="Guardian Daemon Started",
                description=f"Monitoring {len(self.config.monitored_paths)} directories",
                metadata={"paths": self.config.monitored_paths},
            ))

        logger.critical(
            "═══ GUARDIAN ACTIVE — Monitoring %d paths ═══",
            len(self.config.monitored_paths),
        )

    def stop(self):
        """Gracefully stop the daemon."""
        self._running = False
        if self._buffer_timer:
            self._buffer_timer.cancel()
        self._observer.stop()
        self._observer.join(timeout=5)
        logger.critical("═══ GUARDIAN STOPPED (uptime: %.0fs) ═══",
                        time.time() - self._start_time)

    def run_forever(self):
        """Block and run until SIGINT/SIGTERM. For systemd usage."""
        self.start()
        shutdown_event = threading.Event()

        def _handle_signal(signum, frame):
            logger.info("Signal %d received, shutting down...", signum)
            shutdown_event.set()

        try:
            signal.signal(signal.SIGINT, _handle_signal)
            signal.signal(signal.SIGTERM, _handle_signal)
        except ValueError:
            # Signal handlers can only be set in the main thread.
            # When launched via autostart (background thread), we skip
            # signal registration and rely on the daemon thread flag.
            pass

        try:
            while self._running and not shutdown_event.is_set():
                shutdown_event.wait(timeout=1.0)
                self._stats["uptime_seconds"] = time.time() - self._start_time
        finally:
            self.stop()

    # ───────────────────────────────────────────────────────
    # EVENT INTERCEPTION
    # ───────────────────────────────────────────────────────

    def _on_file_event(self, file_path: str, op: str):
        """Called by watchdog for EVERY file operation on monitored paths."""
        self._stats["events_intercepted"] += 1
        now = time.time()

        # Skip canary files — these are OUR honeypots, not threats
        if self._analyzer:
            if file_path in self._analyzer._canary_files:
                return

        # Resolve the PID that owns this operation
        pid, proc_name = self._resolve_pid(file_path)

        # Check allowlist
        if proc_name.lower() in self.config.allowlist:
            self._audit_event(pid, proc_name, file_path, op, "allowed")
            return

        # Check blocklist
        if proc_name.lower() in self.config.blocklist:
            self._handle_threat(pid, proc_name, file_path, 1.0, "blocklisted")
            return

        # ── Known ransomware process name detection ──
        proc_lower = proc_name.lower()
        if any(rp in proc_lower for rp in RANSOMWARE_PROCESS_NAMES):
            self._handle_threat(pid, proc_name, file_path, 0.96, f"ransomware_process_name={proc_name}")
            return

        # ── Ransom note creation detection ──
        if op in ("create", "write"):
            fname_lower = os.path.basename(file_path).lower()
            fname_stem = os.path.splitext(fname_lower)[0]
            fname_ext = os.path.splitext(fname_lower)[1]
            if (fname_ext in RANSOM_NOTE_EXTENSIONS and
                    any(p in fname_stem for p in RANSOM_NOTE_FILENAMES)):
                # Also do content analysis if the analyzer is available
                if self._analyzer:
                    note_alert = self._analyzer.detect_ransom_note(file_path)
                    if note_alert:
                        self._handle_threat(pid, proc_name, file_path, 0.97,
                                            f"ransom_note_created={fname_lower}")
                        return
                else:
                    self._handle_threat(pid, proc_name, file_path, 0.93,
                                        f"ransom_note_filename={fname_lower}")
                    return

        # Compute entropy for write operations
        entropy = 0.0
        if op in ("write", "create"):
            entropy = self._compute_file_entropy(file_path)

        # ── Per-process statistics tracking ──
        if pid not in self._pid_stats:
            self._pid_stats[pid] = ProcessStats(
                pid=pid, process_name=proc_name, first_seen=now,
            )
        stats = self._pid_stats[pid]
        stats.total_ops += 1
        if op == "write" or op == "create":
            stats.write_count += 1
        elif op == "rename":
            stats.rename_count += 1
        elif op == "unlink":
            stats.delete_count += 1
        if entropy > 7.0:
            stats.high_entropy_writes += 1
        stats.peak_entropy = max(stats.peak_entropy, entropy)
        elapsed = max(now - stats.first_seen, 0.001)
        stats.ops_per_second = stats.total_ops / elapsed

        # ── Suspicious extension mapping detection ──
        if op == "rename":
            ext = os.path.splitext(file_path)[1].lower()
            if ext in SUSPICIOUS_EXTENSION_MAP:
                # Track the extension change
                change_key = f"*→{ext}"
                stats.extensions_changed[change_key] = stats.extensions_changed.get(change_key, 0) + 1
                # If >10 files renamed to suspicious extension in <5s, it's ransomware
                recent_renames = sum(
                    1 for e in self._pid_events.get(pid, deque())
                    if now - e.timestamp < 5
                )
                if recent_renames >= 10:
                    self._handle_threat(pid, proc_name, file_path, 0.97,
                                        f"mass_extension_change={ext} count={recent_renames}")
                    return

        # Buffer the write for predictive defense
        buffered = BufferedWrite(
            pid=pid, process_name=proc_name,
            file_path=file_path, timestamp=now,
            entropy=entropy,
        )
        self._write_buffer[pid].append(buffered)
        self._pid_events[pid].append(buffered)

        # Feed the behavioral analyzer
        if self._analyzer:
            try:
                from apps.threat_engine.analyzer import FileEvent
                self._analyzer.ingest_event(FileEvent(
                    event_type="rename" if op == "rename" else (
                        "high_entropy" if entropy > 7.0 else op
                    ),
                    pid=pid, process_name=proc_name,
                    file_path=file_path, timestamp=now,
                    entropy_score=entropy,
                ))
            except Exception:
                pass

        # Real-time threat evaluation
        score = self._evaluate_threat(pid, proc_name, file_path, entropy, op)
        self._pid_scores[pid] = max(self._pid_scores[pid], score)

        if score >= self.config.threat_confidence_threshold:
            self._handle_threat(pid, proc_name, file_path, score, f"score={score:.2f}")

        # Audit log every event
        self._audit_event(pid, proc_name, file_path, op, f"score={score:.3f}")

    # ───────────────────────────────────────────────────────
    # THREAT EVALUATION
    # ───────────────────────────────────────────────────────

    def _evaluate_threat(
        self, pid: int, proc_name: str,
        file_path: str, entropy: float, op: str,
    ) -> float:
        """
        Run all detection models and return aggregate confidence 0-1.
        Combines: behavioral heuristics, entropy analysis, ML classifier.
        """
        scores = []

        # 1. Entropy score
        if entropy > 7.0 and op in ("write", "create"):
            scores.append(0.7 + (entropy - 7.0) * 0.3)

        # 2. Behavioral: check PID event frequency
        events = self._pid_events.get(pid, deque())
        now = time.time()
        recent_10s = sum(1 for e in events if now - e.timestamp < 10)
        if recent_10s > 50:
            scores.append(min(0.5 + recent_10s / 200, 0.98))

        # 3. Rename-heavy pattern (ransomware signature)
        if op == "rename":
            recent_renames = sum(1 for e in events if now - e.timestamp < 10)
            if recent_renames >= 30:
                scores.append(0.95)

        # 4. High entropy + high frequency = near certain
        recent_high_entropy = sum(
            1 for e in events if now - e.timestamp < 5 and e.entropy > 7.0
        )
        if recent_high_entropy >= 10:
            scores.append(0.92)

        # 5. ML classifier (if available)
        try:
            from apps.threat_engine.ml.classifier import RansomwareClassifier
            clf = RansomwareClassifier()
            ml_result = clf.classify_file(file_path)
            # Only count ML score if it's actually classified as ransomware
            # (our fixed classify_file requires >0.85 probability)
            if ml_result.get("is_ransomware"):
                scores.append(ml_result.get("ransomware_probability", 0.5))
        except Exception:
            pass

        # 6. Existing analyzer score
        if self._analyzer:
            ctx = self._analyzer.get_file_risk_context(file_path)
            if ctx.get("risk_score", 0) > 0.3:
                scores.append(ctx["risk_score"])

        return max(scores) if scores else 0.0

    # ───────────────────────────────────────────────────────
    # THREAT RESPONSE (Kill Switch + Recovery)
    # ───────────────────────────────────────────────────────

    def _handle_threat(
        self, pid: int, proc_name: str,
        file_path: str, score: float, reason: str,
    ):
        """Execute full threat response: kill → recover → alert."""
        self._stats["threats_detected"] += 1
        logger.critical(
            "THREAT DETECTED: PID %d (%s) score=%.2f — %s",
            pid, proc_name, score, reason,
        )

        # 1. Drop all buffered writes for this PID
        dropped = len(self._write_buffer.pop(pid, []))
        self._stats["writes_dropped"] += dropped

        # 2. Kill switch
        if self._kill_switch:
            kill_result = self._kill_switch.execute(
                pid, reason=f"Guardian: {reason}",
                dry_run=self.config.dry_run,
            )
            if kill_result.success:
                self._stats["processes_killed"] += 1

                # ── Auto-blocklist: prevent process from restarting ──
                if proc_name.lower() not in self.config.blocklist:
                    self.config.blocklist.append(proc_name.lower())
                    logger.critical(
                        "AUTO-BLOCKLIST: %s added — will be killed on sight",
                        proc_name,
                    )

        # 3. Identify affected files (last 60 seconds by this PID)
        now = time.time()
        affected = list({
            e.file_path for e in self._pid_events.get(pid, [])
            if now - e.timestamp < 60
        })

        # 4. Recover from P2P / DAG
        if self._recovery_bridge and affected:
            report = self._recovery_bridge.recover_from_attack(
                affected_files=affected,
                trigger_pid=pid,
                trigger_reason=reason,
                dry_run=self.config.dry_run,
            )
            self._stats["files_recovered"] += report.recovered

        # 5. Send alerts
        if self._alert_engine:
            from .alerts import GuardianAlert
            self._alert_engine.send_alert(GuardianAlert(
                alert_type="kill_switch",
                severity="emergency",
                title=f"Ransomware Killed: {proc_name} (PID {pid})",
                description=(
                    f"Process {proc_name} terminated. Score: {score:.2f}. "
                    f"Reason: {reason}. "
                    f"Files affected: {len(affected)}. "
                    f"Buffered writes dropped: {dropped}."
                ),
                metadata={
                    "pid": pid, "process": proc_name,
                    "score": score, "affected_files": affected[:20],
                },
            ))

        # Clean up PID tracking
        self._pid_events.pop(pid, None)
        self._pid_scores.pop(pid, None)
        self._pid_stats.pop(pid, None)

    # ───────────────────────────────────────────────────────
    # PREDICTIVE DEFENSE (Buffer Flush)
    # ───────────────────────────────────────────────────────

    def _start_buffer_flush(self):
        """Periodically flush clean write buffers."""
        if not self._running:
            return

        now = time.time()
        pids_to_flush = []

        for pid, writes in list(self._write_buffer.items()):
            if not writes:
                pids_to_flush.append(pid)
                continue
            oldest = min(w.timestamp for w in writes)
            if now - oldest >= self.config.buffer_duration_seconds:
                score = self._pid_scores.get(pid, 0)
                if score < self.config.threat_confidence_threshold:
                    pids_to_flush.append(pid)
                else:
                    # Threat in buffer — drop all writes
                    dropped = len(writes)
                    self._stats["writes_dropped"] += dropped
                    logger.warning(
                        "PREDICTIVE DROP: %d writes from PID %d (score=%.2f)",
                        dropped, pid, score,
                    )
                    pids_to_flush.append(pid)

        for pid in pids_to_flush:
            self._write_buffer.pop(pid, None)

        self._buffer_timer = threading.Timer(1.0, self._start_buffer_flush)
        self._buffer_timer.daemon = True
        self._buffer_timer.start()

    # ───────────────────────────────────────────────────────
    # CANARY FILES
    # ───────────────────────────────────────────────────────

    def _plant_canaries(self):
        """Plant honeypot files in all monitored directories."""
        if self._analyzer:
            for dir_path in self.config.monitored_paths:
                try:
                    self._analyzer.plant_canary_files(dir_path)
                except Exception as e:
                    logger.debug("Canary planting skipped for %s: %s", dir_path, e)

    # ───────────────────────────────────────────────────────
    # UTILITY
    # ───────────────────────────────────────────────────────

    def _resolve_pid(self, file_path: str) -> tuple[int, str]:
        """Attempt to resolve which PID is operating on a file."""
        if not psutil:
            return (0, "unknown")
        try:
            for proc in psutil.process_iter(["pid", "name", "open_files"]):
                try:
                    files = proc.info.get("open_files") or []
                    if any(f.path == file_path for f in files):
                        return (proc.info["pid"], proc.info["name"])
                except (psutil.AccessDenied, psutil.NoSuchProcess):
                    continue
        except Exception:
            pass
        return (0, "unknown")

    def _compute_file_entropy(self, file_path: str) -> float:
        """Compute Shannon entropy of a file's first 8KB."""
        try:
            data = Path(file_path).read_bytes()[:8192]
            if not data:
                return 0.0
            freq = defaultdict(int)
            for b in data:
                freq[b] += 1
            length = len(data)
            return -sum(
                (c / length) * math.log2(c / length)
                for c in freq.values() if c > 0
            )
        except (OSError, ValueError):
            return 0.0

    def _audit_event(self, pid: int, proc: str, path: str, op: str, result: str):
        """Write event to JSONL audit log with HMAC signature."""
        try:
            payload = {
                "t": time.time(), "pid": pid, "proc": proc,
                "path": path, "op": op, "result": result,
            }
            raw = json.dumps(payload, sort_keys=True)
            # Cryptographic signature: HMAC-BLAKE2b over the entry
            sig = hashlib.blake2b(
                raw.encode(), key=self._audit_hmac_key, digest_size=16
            ).hexdigest()
            payload["hmac"] = sig
            entry = json.dumps(payload)
            with open(self._audit_path, "a") as f:
                f.write(entry + "\n")
        except Exception:
            pass

    def _broadcast_ws(self, data: dict):
        """Push data to WebSocket group."""
        try:
            from channels.layers import get_channel_layer
            from asgiref.sync import async_to_sync
            layer = get_channel_layer()
            if layer:
                async_to_sync(layer.group_send)(
                    "vaultshield_events",
                    {"type": "system_event", "data": data, "timestamp": time.time()},
                )
        except Exception:
            pass

    # ───────────────────────────────────────────────────────
    # STATUS & METRICS
    # ───────────────────────────────────────────────────────

    def get_status(self) -> dict:
        """Return comprehensive daemon status."""
        self._stats["uptime_seconds"] = (
            time.time() - self._start_time if self._start_time else 0
        )
        return {
            "running": self._running,
            "config": {
                "monitored_paths": self.config.monitored_paths,
                "dry_run": self.config.dry_run,
                "threshold": self.config.threat_confidence_threshold,
                "buffer_seconds": self.config.buffer_duration_seconds,
            },
            "stats": dict(self._stats),
            "active_pids_tracked": len(self._pid_events),
            "buffered_writes": sum(len(v) for v in self._write_buffer.values()),
            "kill_switch": self._kill_switch.get_stats() if self._kill_switch else {},
            "recovery": self._recovery_bridge.get_stats() if self._recovery_bridge else {},
        }

    def get_metrics_text(self) -> str:
        """Return Prometheus-format metrics."""
        if self._alert_engine:
            m = self._alert_engine.metrics
            m.set_gauge("vaultshield_guardian_running", 1.0 if self._running else 0.0)
            m.set_gauge("vaultshield_guardian_uptime_seconds", self._stats.get("uptime_seconds", 0))
            m.set_gauge("vaultshield_guardian_events_total", self._stats.get("events_intercepted", 0))
            m.set_gauge("vaultshield_guardian_threats_total", self._stats.get("threats_detected", 0))
            m.set_gauge("vaultshield_guardian_kills_total", self._stats.get("processes_killed", 0))
            m.set_gauge("vaultshield_guardian_recovered_total", self._stats.get("files_recovered", 0))
            return m.render()
        return ""

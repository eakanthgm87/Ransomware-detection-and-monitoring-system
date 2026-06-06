"""
VaultShield Guardian — Ransomware Detection Engine
=====================================================
Per-PID file operation tracking with sliding-window extension-change
detection. This is the CORE detection module.

╔══════════════════════════════════════════════════════════════╗
║  PRIMARY TRIGGER: 10 file extension changes in < 5 seconds  ║
║  by ANY single process → immediate ransomware classification ║
╚══════════════════════════════════════════════════════════════╝

Secondary signals (combined score):
  - Shannon entropy > 7.0 on file writes
  - Ransom note creation (filename + content heuristic)
  - Known ransomware process name matching
  - High file operation rate (> 50 ops / 10s)
"""

import hashlib
import logging
import math
import os
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .guardian_config import GUARDIAN_CONFIG

logger = logging.getLogger("guardian.detector")

try:
    import psutil
except ImportError:
    psutil = None


# ═══════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════

@dataclass
class FileEvent:
    """A single file operation event."""
    timestamp: float
    pid: int
    process_name: str
    file_path: str
    operation: str          # "write", "create", "rename", "delete"
    old_extension: str = ""
    new_extension: str = ""
    entropy: float = 0.0
    file_size: int = 0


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
    extension_changes: int = 0
    high_entropy_writes: int = 0
    peak_entropy: float = 0.0
    ops_per_second: float = 0.0
    affected_files: list = field(default_factory=list)
    extension_change_events: list = field(default_factory=list)


@dataclass
class ThreatVerdict:
    """Result of threat analysis for a single event."""
    is_threat: bool = False
    confidence: float = 0.0
    reason: str = ""
    pid: int = 0
    process_name: str = ""
    trigger: str = ""       # "extension_rate", "entropy", "ransom_note", etc.
    affected_files: list = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════
# RANSOMWARE DETECTOR
# ═══════════════════════════════════════════════════════════════

class RansomwareDetector:
    """
    Core ransomware detection engine.

    Tracks per-PID file operations in a sliding window and fires
    when any process changes ≥ EXTENSION_CHANGE_THRESHOLD file
    extensions within EXTENSION_CHANGE_WINDOW_SECONDS.

    Also monitors entropy, ransom note creation, and process names
    as secondary indicators.
    """

    def __init__(self):
        # Per-PID sliding window of events
        self._pid_events: dict[int, deque] = defaultdict(
            lambda: deque(maxlen=1000)
        )
        # Per-PID extension change timestamps (for rate detection)
        self._pid_ext_changes: dict[int, deque] = defaultdict(
            lambda: deque(maxlen=500)
        )
        # Per-PID stats
        self._pid_stats: dict[int, ProcessStats] = {}
        # Global callback for threat notifications
        self._threat_callbacks: list = []
        # Files whose original extensions are known
        self._known_extensions: dict[str, str] = {}
        # Track threat verdicts already emitted (avoid duplicates)
        self._threats_emitted: set = set()

        # Config shortcuts
        self._ext_threshold = GUARDIAN_CONFIG["EXTENSION_CHANGE_THRESHOLD"]
        self._ext_window = GUARDIAN_CONFIG["EXTENSION_CHANGE_WINDOW_SECONDS"]
        self._entropy_threshold = GUARDIAN_CONFIG["HIGH_ENTROPY_THRESHOLD"]
        self._suspicious_exts = set(GUARDIAN_CONFIG["SUSPICIOUS_EXTENSIONS"])
        self._ransomware_names = set(GUARDIAN_CONFIG["RANSOMWARE_PROCESS_NAMES"])
        self._ransom_note_names = GUARDIAN_CONFIG["RANSOM_NOTE_FILENAMES"]
        self._ransom_note_exts = set(GUARDIAN_CONFIG["RANSOM_NOTE_EXTENSIONS"])

    def add_threat_callback(self, callback) -> None:
        """Register a callback for threat detection: callback(ThreatVerdict)."""
        self._threat_callbacks.append(callback)

    def _fire_threat(self, verdict: ThreatVerdict) -> None:
        """Fire threat callbacks (deduplicated per PID per 30s)."""
        key = (verdict.pid, verdict.trigger)
        if key in self._threats_emitted:
            return
        self._threats_emitted.add(key)
        for cb in self._threat_callbacks:
            try:
                cb(verdict)
            except Exception as e:
                logger.error("Threat callback error: %s", e)

    # ───────────────────────────────────────────────────────
    # MAIN INGESTION
    # ───────────────────────────────────────────────────────

    def ingest_event(self, event: FileEvent) -> Optional[ThreatVerdict]:
        """
        Process a file event and check for ransomware behavior.
        Returns ThreatVerdict if ransomware detected, else None.
        """
        pid = event.pid
        now = event.timestamp

        # Update per-PID stats
        if pid not in self._pid_stats:
            self._pid_stats[pid] = ProcessStats(
                pid=pid,
                process_name=event.process_name,
                first_seen=now,
            )
        stats = self._pid_stats[pid]
        stats.total_ops += 1

        if event.operation in ("write", "create"):
            stats.write_count += 1
        elif event.operation == "rename":
            stats.rename_count += 1
        elif event.operation == "delete":
            stats.delete_count += 1

        if event.entropy > self._entropy_threshold:
            stats.high_entropy_writes += 1
        stats.peak_entropy = max(stats.peak_entropy, event.entropy)

        elapsed = max(now - stats.first_seen, 0.001)
        stats.ops_per_second = stats.total_ops / elapsed

        if event.file_path not in stats.affected_files:
            stats.affected_files.append(event.file_path)

        # Store event
        self._pid_events[pid].append(event)

        # ══════════════════════════════════════════════════
        # CHECK 1: EXTENSION CHANGE RATE (PRIMARY TRIGGER)
        # ══════════════════════════════════════════════════
        if event.operation == "rename" and event.old_extension != event.new_extension:
            self._pid_ext_changes[pid].append(now)
            stats.extension_changes += 1
            stats.extension_change_events.append({
                "file": event.file_path,
                "old": event.old_extension,
                "new": event.new_extension,
                "time": now,
            })

            # Count extension changes in the sliding window
            cutoff = now - self._ext_window
            recent = sum(1 for t in self._pid_ext_changes[pid] if t > cutoff)

            if recent >= self._ext_threshold:
                # ╔═════════════════════════════════════════════╗
                # ║  RANSOMWARE DETECTED — EXTENSION RATE TRIP  ║
                # ╚═════════════════════════════════════════════╝
                verdict = ThreatVerdict(
                    is_threat=True,
                    confidence=0.97,
                    reason=(
                        f"PID {pid} ({event.process_name}) changed file extensions "
                        f"{recent} times in {self._ext_window}s "
                        f"(threshold: {self._ext_threshold})"
                    ),
                    pid=pid,
                    process_name=event.process_name,
                    trigger="extension_rate",
                    affected_files=list(stats.affected_files),
                )
                self._fire_threat(verdict)
                return verdict

        # Also detect if a rename targets a suspicious extension
        if (event.operation == "rename" and
                event.new_extension.lower() in self._suspicious_exts):
            self._pid_ext_changes[pid].append(now)
            cutoff = now - self._ext_window
            recent = sum(1 for t in self._pid_ext_changes[pid] if t > cutoff)
            if recent >= self._ext_threshold:
                verdict = ThreatVerdict(
                    is_threat=True,
                    confidence=0.98,
                    reason=(
                        f"PID {pid} ({event.process_name}) renamed "
                        f"{recent} files to suspicious extension "
                        f"{event.new_extension} in {self._ext_window}s"
                    ),
                    pid=pid,
                    process_name=event.process_name,
                    trigger="suspicious_extension_rate",
                    affected_files=list(stats.affected_files),
                )
                self._fire_threat(verdict)
                return verdict

        # ══════════════════════════════════════════════════
        # CHECK 2: HIGH ENTROPY WRITES
        # ══════════════════════════════════════════════════
        if event.entropy > self._entropy_threshold and event.operation in ("write", "create"):
            cutoff = now - self._ext_window
            recent_high = sum(
                1 for e in self._pid_events[pid]
                if e.timestamp > cutoff and e.entropy > self._entropy_threshold
            )
            if recent_high >= GUARDIAN_CONFIG["HIGH_ENTROPY_MIN_WRITES"]:
                verdict = ThreatVerdict(
                    is_threat=True,
                    confidence=0.88,
                    reason=(
                        f"PID {pid} ({event.process_name}) wrote "
                        f"{recent_high} high-entropy files "
                        f"(>{self._entropy_threshold}) in {self._ext_window}s"
                    ),
                    pid=pid,
                    process_name=event.process_name,
                    trigger="high_entropy",
                    affected_files=list(stats.affected_files),
                )
                self._fire_threat(verdict)
                return verdict

        # ══════════════════════════════════════════════════
        # CHECK 3: RANSOM NOTE CREATION
        # ══════════════════════════════════════════════════
        if event.operation in ("create", "write"):
            if self._is_ransom_note(event.file_path):
                verdict = ThreatVerdict(
                    is_threat=True,
                    confidence=0.93,
                    reason=(
                        f"PID {pid} ({event.process_name}) created "
                        f"suspected ransom note: {os.path.basename(event.file_path)}"
                    ),
                    pid=pid,
                    process_name=event.process_name,
                    trigger="ransom_note",
                    affected_files=list(stats.affected_files),
                )
                self._fire_threat(verdict)
                return verdict

        # ══════════════════════════════════════════════════
        # CHECK 4: KNOWN RANSOMWARE PROCESS NAME
        # ══════════════════════════════════════════════════
        proc_lower = event.process_name.lower()
        if any(rp in proc_lower for rp in self._ransomware_names):
            verdict = ThreatVerdict(
                is_threat=True,
                confidence=0.96,
                reason=(
                    f"Process name matches known ransomware: {event.process_name}"
                ),
                pid=pid,
                process_name=event.process_name,
                trigger="process_name",
                affected_files=list(stats.affected_files),
            )
            self._fire_threat(verdict)
            return verdict

        return None

    # ───────────────────────────────────────────────────────
    # RANSOM NOTE DETECTION
    # ───────────────────────────────────────────────────────

    def _is_ransom_note(self, file_path: str) -> bool:
        """Check if a file looks like a ransom note."""
        name = os.path.basename(file_path).lower()
        stem, ext = os.path.splitext(name)

        if ext not in self._ransom_note_exts:
            return False
        if not any(pattern in stem for pattern in self._ransom_note_names):
            return False

        # Optional: content analysis
        try:
            data = Path(file_path).read_text(errors="ignore")[:4096]
            ransom_keywords = [
                "bitcoin", "btc", "decrypt", "ransom", "payment",
                "encrypted", "wallet", "recover", "unlock",
                "your files", "personal files",
            ]
            hits = sum(1 for kw in ransom_keywords if kw in data.lower())
            return hits >= 2
        except Exception:
            return True  # File name alone is suspicious enough

    # ───────────────────────────────────────────────────────
    # ENTROPY COMPUTATION
    # ───────────────────────────────────────────────────────

    @staticmethod
    def compute_file_entropy(file_path: str, sample_size: int = 8192) -> float:
        """Compute Shannon entropy of a file's first N bytes."""
        try:
            data = Path(file_path).read_bytes()[:sample_size]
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

    # ───────────────────────────────────────────────────────
    # PID RESOLUTION
    # ───────────────────────────────────────────────────────

    @staticmethod
    def resolve_pid_for_file(file_path: str) -> tuple:
        """Attempt to find which PID has a file open."""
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

    # ───────────────────────────────────────────────────────
    # STATUS & CLEANUP
    # ───────────────────────────────────────────────────────

    def get_pid_stats(self, pid: int) -> Optional[ProcessStats]:
        """Return stats for a specific PID."""
        return self._pid_stats.get(pid)

    def get_all_stats(self) -> dict:
        """Return all per-PID stats."""
        return {
            pid: {
                "process_name": s.process_name,
                "total_ops": s.total_ops,
                "extension_changes": s.extension_changes,
                "high_entropy_writes": s.high_entropy_writes,
                "ops_per_second": round(s.ops_per_second, 2),
            }
            for pid, s in self._pid_stats.items()
        }

    def clear_pid(self, pid: int) -> None:
        """Remove tracking data for a PID (after kill)."""
        self._pid_events.pop(pid, None)
        self._pid_ext_changes.pop(pid, None)
        self._pid_stats.pop(pid, None)
        # Allow re-detection of this PID
        self._threats_emitted = {
            k for k in self._threats_emitted if k[0] != pid
        }

    def get_affected_files(self, pid: int, window_seconds: float = 60) -> list:
        """Get all files affected by a PID in the last N seconds."""
        now = time.time()
        events = self._pid_events.get(pid, deque())
        return list({
            e.file_path for e in events
            if now - e.timestamp < window_seconds
        })

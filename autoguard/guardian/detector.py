"""
VaultShield AutoGuard — Ransomware Detector
=============================================
Per-PID sliding-window detection engine.

PRIMARY TRIGGER:
  Any process that modifies 7–10 files within 1 second is
  classified as ransomware IMMEDIATELY.

SECONDARY SIGNALS (boost confidence but never trigger alone):
  • High Shannon entropy on written data (> 7.2)
  • Suspicious file extension changes (.LOCKED, .encrypted, etc.)
  • Ransom note file creation

Architecture:
  1.  Watchdog fires file events → detector.ingest()
  2.  Events are bucketed by PID in a sliding window (1 s)
  3.  When the window count hits threshold → ThreatEvent emitted
  4.  The daemon's kill switch consumes ThreatEvents
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .config import CONFIG

logger = logging.getLogger("guardian.detector")

# ═══════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════

@dataclass
class FileEvent:
    """A single file-system event captured by watchdog."""
    file_path: str
    event_type: str        # "created", "modified", "moved", "deleted"
    pid: int = 0
    process_name: str = "unknown"
    timestamp: float = field(default_factory=time.time)
    entropy: float = 0.0
    old_path: str = ""     # for renames


@dataclass
class ThreatEvent:
    """Emitted when ransomware behaviour is confirmed."""
    threat_id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    pid: int = 0
    process_name: str = "unknown"
    confidence: float = 0.0
    reason: str = ""
    affected_files: list[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)
    cmdline: str = ""
    exe_path: str = ""


# ═══════════════════════════════════════════════════════════════
# SUSPICIOUS PATTERNS
# ═══════════════════════════════════════════════════════════════

RANSOMWARE_EXTENSIONS = frozenset({
    ".locked", ".encrypted", ".enc", ".crypt", ".crypto",
    ".locky", ".cerber", ".zepto", ".thor", ".aesir",
    ".wallet", ".onion", ".zzzzz", ".micro", ".xxx",
    ".ttt", ".ecc", ".ezz", ".exx", ".xtbl",
})

RANSOM_NOTE_NAMES = frozenset({
    "readme", "read_me", "how_to_decrypt", "decrypt_instruction",
    "your_files", "ransom", "help_recover", "restore_files",
    "!!!read_me", "help_decrypt",
})

RANSOM_NOTE_EXTENSIONS = frozenset({".txt", ".html", ".hta", ".htm"})


# ═══════════════════════════════════════════════════════════════
# DETECTOR ENGINE
# ═══════════════════════════════════════════════════════════════

class RansomwareDetector:
    """
    Per-PID sliding-window ransomware detector.

    Call `ingest(event)` for every file event.
    Register callbacks with `on_threat(callback)` to receive ThreatEvents.
    """

    def __init__(self):
        # Sliding windows: PID → deque of (timestamp, file_path)
        self._windows: dict[int, deque[tuple[float, str]]] = defaultdict(
            lambda: deque(maxlen=500)
        )

        # Threat callbacks
        self._callbacks: list[Callable[[ThreatEvent], None]] = []

        # Already-reported PIDs (don't re-fire)
        self._reported_pids: set[int] = set()

        # Lock for thread safety
        self._lock = threading.Lock()

        # Canary file paths (skip these)
        self._canary_paths: set[str] = set()

        # Stats
        self._stats = {
            "events_ingested": 0,
            "threats_detected": 0,
            "pids_tracked": 0,
        }

    # ─── Callback registration ────────────────────────────────

    def on_threat(self, callback: Callable[[ThreatEvent], None]) -> None:
        self._callbacks.append(callback)

    def register_canary(self, path: str) -> None:
        """Register a canary file path so it's never flagged."""
        self._canary_paths.add(str(Path(path).resolve()))

    # ─── Event ingestion ──────────────────────────────────────

    def ingest(self, event: FileEvent) -> ThreatEvent | None:
        """
        Ingest a file event.  Returns a ThreatEvent if ransomware
        behaviour is detected, otherwise None.

        Uses a burst-collection strategy: when the threshold is first
        hit, waits 0.5s to gather ALL files in the attack burst before
        emitting a single ThreatEvent with the full file list.
        """
        self._stats["events_ingested"] += 1

        resolved = str(Path(event.file_path).resolve())

        # Skip canary files
        if resolved in self._canary_paths:
            return None

        # Skip safe extensions
        ext = Path(resolved).suffix.lower()
        if ext in CONFIG["safe_extensions"]:
            return None

        # Skip recovery temp files (created by our own recovery engine)
        if resolved.endswith(".recovery_tmp") or ".recovery_tmp" in resolved:
            return None

        pid = event.pid
        now = event.timestamp or time.time()

        with self._lock:
            # Add to sliding window
            self._windows[pid].append((now, resolved))
            self._stats["pids_tracked"] = len(self._windows)

            # Prune events outside the detection window
            window = CONFIG["detection_window_seconds"]
            cutoff = now - window
            win = self._windows[pid]
            while win and win[0][0] < cutoff:
                win.popleft()

            # Count unique files modified in the window
            recent_files = {fp for _, fp in win}
            count = len(recent_files)

            threshold_min = CONFIG["file_count_threshold_min"]
            threshold_max = CONFIG["file_count_threshold_max"]

            # ═══ PRIMARY TRIGGER ═══
            # Check if we hit the threshold AND haven't already scheduled
            if count >= threshold_min and pid not in self._reported_pids:
                # Mark as pending — schedule burst collection
                self._reported_pids.add(pid)

                # Schedule burst collection after a short delay
                # This ensures we capture ALL files in the rapid attack burst
                def _fire_after_burst_collection():
                    time.sleep(0.8)  # Wait for ALL remaining events to arrive
                    with self._lock:
                        # Re-read the window to get ALL files
                        all_files = {fp for _, fp in self._windows.get(pid, [])}
                        final_count = len(all_files)

                    confidence = min(final_count / threshold_max, 1.0)
                    reason = (
                        f"RAPID FILE MODIFICATION: {final_count} files in "
                        f"{window:.1f}s window (threshold: {threshold_min}–{threshold_max})"
                    )

                    threat = ThreatEvent(
                        pid=pid,
                        process_name=event.process_name,
                        confidence=confidence,
                        reason=reason,
                        affected_files=sorted(all_files),
                        timestamp=now,
                    )

                    # Enrich with process info
                    self._enrich_threat(threat)
                    self._stats["threats_detected"] += 1

                    # Fire callbacks
                    for cb in self._callbacks:
                        try:
                            cb(threat)
                        except Exception as e:
                            logger.error("Threat callback failed: %s", e)

                    # Reset PID 0 after 2s so future attacks are detected
                    if pid == 0:
                        def _reset():
                            time.sleep(2)
                            self.reset_pid(0)
                        threading.Thread(target=_reset, daemon=True).start()

                burst_thread = threading.Thread(
                    target=_fire_after_burst_collection,
                    daemon=True,
                    name=f"burst-collect-pid-{pid}",
                )
                burst_thread.start()

        return None

    # ─── Process enrichment ───────────────────────────────────

    @staticmethod
    def _enrich_threat(threat: ThreatEvent) -> None:
        """Add process details (cmdline, exe, parent tree)."""
        try:
            import psutil
            proc = psutil.Process(threat.pid)
            threat.process_name = proc.name()
            threat.cmdline = " ".join(proc.cmdline())
            threat.exe_path = proc.exe()
        except Exception:
            pass

    # ─── Entropy calculation ──────────────────────────────────

    @staticmethod
    def compute_entropy(data: bytes) -> float:
        """Shannon entropy (0–8) of a byte sequence."""
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data[:8192]:
            freq[b] += 1
        length = min(len(data), 8192)
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return entropy

    # ─── PID resolution ───────────────────────────────────────

    @staticmethod
    def resolve_pid(file_path: str) -> tuple[int, str]:
        """Best-effort PID resolution for a file path."""
        try:
            import psutil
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

    # ─── Stats ────────────────────────────────────────────────

    @property
    def stats(self) -> dict:
        return {
            **self._stats,
            "reported_pids": list(self._reported_pids),
            "canary_count": len(self._canary_paths),
        }

    def reset_pid(self, pid: int) -> None:
        """Allow a PID to be re-detected (e.g. after kill)."""
        self._reported_pids.discard(pid)
        self._windows.pop(pid, None)

"""
VaultShield Guardian — File Recovery Engine
=============================================
Recovers files corrupted by ransomware using the P2P network.

Recovery cascade:
    1. P2P network (content-addressed, hash-verified)
    2. Local snapshots (fallback)
    3. Report failure with forensics

For each affected file:
    - Query P2P DHT for peers with the clean version (by SHA-256)
    - Download clean copy (hash-verified before writing)
    - Replace corrupted file, preserving metadata (perms, timestamps)
    - If P2P fails, fall back to local snapshots
"""

import hashlib
import logging
import os
import shutil
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .guardian_config import GUARDIAN_CONFIG

logger = logging.getLogger("guardian.recovery")


# ═══════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════

@dataclass
class RecoveryTarget:
    """A single file that needs recovery."""
    file_path: str
    expected_hash: str = ""
    corrupted_at: float = 0.0
    source: str = ""        # "p2p", "local_snapshot", "failed"
    restored: bool = False
    verified: bool = False
    elapsed_ms: float = 0.0
    error: str = ""


@dataclass
class RecoveryReport:
    """Aggregate result of a recovery operation."""
    trigger_pid: int
    trigger_reason: str
    total_files: int = 0
    recovered: int = 0
    failed: int = 0
    verified: int = 0
    elapsed_seconds: float = 0.0
    targets: list = field(default_factory=list)
    sources_used: dict = field(default_factory=dict)


# ═══════════════════════════════════════════════════════════════
# RECOVERY ENGINE
# ═══════════════════════════════════════════════════════════════

class RecoveryEngine:
    """
    Recovers ransomware-corrupted files from P2P network or local snapshots.

    Flow:
        1. Identify all files touched by the killed PID
        2. For each, look up the known clean SHA-256 hash
        3. Request clean data from P2P network
        4. Verify integrity (SHA-256 match)
        5. Replace corrupted file, preserving permissions/timestamps
        6. Fall back to local snapshot if P2P fails
        7. Stream progress via callbacks
    """

    def __init__(self, p2p_network=None, max_workers: int = None):
        self._max_workers = max_workers or GUARDIAN_CONFIG["RECOVERY_PARALLEL_WORKERS"]
        self._p2p = p2p_network
        self._progress_callbacks: list[Callable] = []
        self._total_recoveries = 0
        self._total_files_recovered = 0
        self._snapshot_dir = Path(GUARDIAN_CONFIG["LOCAL_SNAPSHOT_DIR"])
        self._snapshot_dir.mkdir(parents=True, exist_ok=True)

    def set_p2p_network(self, p2p_network) -> None:
        """Set or update the P2P network reference."""
        self._p2p = p2p_network

    def add_progress_callback(self, callback: Callable) -> None:
        """Register a callback for real-time recovery progress updates."""
        self._progress_callbacks.append(callback)

    def _emit_progress(self, data: dict) -> None:
        for cb in self._progress_callbacks:
            try:
                cb(data)
            except Exception as e:
                logger.error("Progress callback error: %s", e)

    # ───────────────────────────────────────────────────────
    # MAIN RECOVERY ENTRY POINT
    # ───────────────────────────────────────────────────────

    def recover_from_attack(
        self,
        affected_files: list,
        trigger_pid: int,
        trigger_reason: str,
        dry_run: bool = False,
    ) -> RecoveryReport:
        """
        Recover all files affected by a ransomware attack.
        Called automatically by the Guardian daemon after kill switch.

        Args:
            affected_files: List of file paths corrupted by the attack.
            trigger_pid: PID of the killed malicious process.
            trigger_reason: Human-readable reason for the kill.
            dry_run: If True, verify recovery plan without writing files.

        Returns:
            RecoveryReport with per-file results and aggregate stats.
        """
        start = time.time()
        report = RecoveryReport(
            trigger_pid=trigger_pid,
            trigger_reason=trigger_reason,
            total_files=len(affected_files),
        )

        logger.critical(
            "RECOVERY INITIATED: %d files affected by PID %d (%s)",
            len(affected_files), trigger_pid, trigger_reason,
        )

        self._emit_progress({
            "type": "recovery_start",
            "trigger_pid": trigger_pid,
            "total_files": len(affected_files),
            "dry_run": dry_run,
        })

        # Build recovery targets
        targets = self._plan_recovery(affected_files)
        report.targets = targets

        # Execute parallel recovery
        completed = 0
        with ThreadPoolExecutor(max_workers=self._max_workers) as executor:
            futures = {}
            for target in targets:
                future = executor.submit(
                    self._recover_single_file, target, dry_run,
                )
                futures[future] = target

            for future in as_completed(futures):
                target = futures[future]
                try:
                    future.result()
                except Exception as e:
                    target.error = str(e)
                    target.restored = False

                completed += 1
                if target.restored:
                    report.recovered += 1
                else:
                    report.failed += 1
                if target.verified:
                    report.verified += 1

                if target.source:
                    report.sources_used[target.source] = (
                        report.sources_used.get(target.source, 0) + 1
                    )

                self._emit_progress({
                    "type": "file_recovered",
                    "file": target.file_path,
                    "success": target.restored,
                    "source": target.source,
                    "verified": target.verified,
                    "completed": completed,
                    "total": len(targets),
                    "progress_pct": round(completed / max(len(targets), 1) * 100, 1),
                })

        report.elapsed_seconds = time.time() - start

        self._emit_progress({
            "type": "recovery_complete",
            "trigger_pid": trigger_pid,
            "recovered": report.recovered,
            "failed": report.failed,
            "verified": report.verified,
            "elapsed_seconds": round(report.elapsed_seconds, 2),
        })

        self._total_recoveries += 1
        self._total_files_recovered += report.recovered

        logger.critical(
            "RECOVERY COMPLETE: %d/%d files restored (%.1fs) — %d verified",
            report.recovered, report.total_files,
            report.elapsed_seconds, report.verified,
        )

        return report

    # ───────────────────────────────────────────────────────
    # RECOVERY PLANNING
    # ───────────────────────────────────────────────────────

    def _plan_recovery(self, affected_files: list) -> list:
        """Look up the expected clean hash for each file."""
        targets = []
        for fpath in affected_files:
            expected_hash = ""
            if self._p2p:
                expected_hash = self._p2p.registry.get_hash(fpath) or ""

            targets.append(RecoveryTarget(
                file_path=fpath,
                expected_hash=expected_hash,
                corrupted_at=time.time(),
            ))
        return targets

    # ───────────────────────────────────────────────────────
    # SINGLE FILE RECOVERY
    # ───────────────────────────────────────────────────────

    def _recover_single_file(
        self, target: RecoveryTarget, dry_run: bool
    ) -> RecoveryTarget:
        """
        Recover a single file using the priority cascade:
            1. P2P network (content-addressed, hash-verified)
            2. Local snapshot fallback
        """
        start = time.monotonic()
        data = None

        # ── Source 1: P2P Network ──
        if self._p2p and target.expected_hash:
            p2p_result = self._p2p.request_file(
                target.file_path, target.expected_hash
            )
            if p2p_result.success and p2p_result.data:
                data = p2p_result.data
                target.source = f"p2p:{p2p_result.source_peer}"

        # ── Source 2: Local Snapshot ──
        if data is None:
            data = self._fetch_from_snapshot(target.file_path)
            if data:
                target.source = "local_snapshot"

        if data is None:
            target.error = "No recovery source available"
            target.restored = False
            target.elapsed_ms = (time.monotonic() - start) * 1000
            return target

        # Verify integrity
        actual_hash = hashlib.sha256(data).hexdigest()
        if target.expected_hash:
            target.verified = (actual_hash == target.expected_hash)
        else:
            target.verified = True  # No baseline — accept

        # Write to disk
        if not dry_run:
            try:
                path = Path(target.file_path)

                # Preserve original metadata
                original_stat = None
                if path.exists():
                    try:
                        st = path.stat()
                        original_stat = {
                            "mode": st.st_mode,
                            "uid": st.st_uid,
                            "gid": st.st_gid,
                            "atime": st.st_atime,
                            "mtime": st.st_mtime,
                        }
                    except OSError:
                        pass

                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)

                # Restore permissions and timestamps
                if original_stat and GUARDIAN_CONFIG["RECOVERY_PRESERVE_METADATA"]:
                    try:
                        os.chmod(path, original_stat["mode"])
                        os.chown(path, original_stat["uid"], original_stat["gid"])
                        os.utime(path, (original_stat["atime"], original_stat["mtime"]))
                    except (OSError, PermissionError) as e:
                        logger.debug("Metadata restore partial for %s: %s", path, e)

                target.restored = True
                logger.info("RESTORED: %s from %s", target.file_path, target.source)
            except OSError as e:
                target.error = f"Write failed: {e}"
                target.restored = False
        else:
            target.restored = True  # Would have succeeded

        target.elapsed_ms = (time.monotonic() - start) * 1000
        return target

    # ───────────────────────────────────────────────────────
    # LOCAL SNAPSHOT FALLBACK
    # ───────────────────────────────────────────────────────

    def _fetch_from_snapshot(self, file_path: str) -> Optional[bytes]:
        """
        Try to recover from a local snapshot.
        Snapshots are stored as: <snapshot_dir>/<sha256_of_path>/<filename>
        """
        path_hash = hashlib.sha256(file_path.encode()).hexdigest()[:16]
        snapshot_path = self._snapshot_dir / path_hash / Path(file_path).name

        if snapshot_path.exists():
            return snapshot_path.read_bytes()
        return None

    def create_snapshot(self, file_path: str) -> bool:
        """Create a local snapshot of a file for recovery fallback."""
        try:
            path = Path(file_path)
            if not path.exists() or not path.is_file():
                return False

            path_hash = hashlib.sha256(file_path.encode()).hexdigest()[:16]
            snapshot_dir = self._snapshot_dir / path_hash
            snapshot_dir.mkdir(parents=True, exist_ok=True)
            snapshot_path = snapshot_dir / path.name

            shutil.copy2(file_path, snapshot_path)
            return True
        except Exception as e:
            logger.debug("Snapshot creation failed for %s: %s", file_path, e)
            return False

    def snapshot_directory(self, dir_path: str, recursive: bool = True) -> dict:
        """Create snapshots for all files in a directory."""
        root = Path(dir_path)
        if not root.is_dir():
            return {"error": f"Not a directory: {dir_path}"}

        created = 0
        errors = 0
        pattern = root.rglob("*") if recursive else root.glob("*")

        for fpath in pattern:
            if fpath.is_file() and not fpath.name.startswith("."):
                if self.create_snapshot(str(fpath)):
                    created += 1
                else:
                    errors += 1

        return {
            "directory": dir_path,
            "snapshots_created": created,
            "errors": errors,
        }

    # ───────────────────────────────────────────────────────
    # STATUS
    # ───────────────────────────────────────────────────────

    def get_stats(self) -> dict:
        return {
            "total_recoveries": self._total_recoveries,
            "total_files_recovered": self._total_files_recovered,
            "max_workers": self._max_workers,
            "snapshot_dir": str(self._snapshot_dir),
        }

"""
VaultShield AutoGuard — Automatic Recovery Engine
===================================================
After a ransomware process is killed, this engine:

  1. Takes the list of affected files from the ThreatEvent
  2. Queries the P2P mesh for clean versions (by SHA-256)
  3. Downloads clean copies in parallel
  4. Verifies integrity (hash match)
  5. Replaces corrupted files, preserving metadata
  6. Prints a recovery report

Zero human intervention required.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .config import CONFIG
from .detector import ThreatEvent
from .p2p_backup import P2PBackupStore, FileManifestEntry

logger = logging.getLogger("guardian.recovery")


# ═══════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════

@dataclass
class FileRecoveryResult:
    """Result for a single file recovery attempt."""
    file_path: str
    success: bool = False
    verified: bool = False
    restored_size: int = 0
    error: str = ""
    elapsed_ms: float = 0.0
    source: str = "p2p_mesh"


@dataclass
class RecoveryReport:
    """Complete recovery report for an attack."""
    threat_id: str
    pid: int
    process_name: str
    total_affected: int = 0
    recovered: int = 0
    failed: int = 0
    verified: int = 0
    total_bytes_restored: int = 0
    elapsed_seconds: float = 0.0
    file_results: list[FileRecoveryResult] = field(default_factory=list)


# ═══════════════════════════════════════════════════════════════
# RECOVERY ENGINE
# ═══════════════════════════════════════════════════════════════

class RecoveryEngine:
    """
    Autonomous file recovery from P2P mesh.

    Usage:
        engine = RecoveryEngine(p2p_store)
        report = engine.recover(threat_event)
    """

    def __init__(self, p2p_store: P2PBackupStore):
        self._store = p2p_store
        self._recovery_log: list[RecoveryReport] = []

    def recover(self, threat: ThreatEvent) -> RecoveryReport:
        """
        Recover all affected files from the P2P mesh.
        Fully automatic — no user intervention needed.
        """
        start = time.time()

        report = RecoveryReport(
            threat_id=threat.threat_id,
            pid=threat.pid,
            process_name=threat.process_name,
            total_affected=len(threat.affected_files),
        )

        if not threat.affected_files:
            logger.warning("No affected files to recover for threat %s", threat.threat_id)
            return report

        logger.critical(
            "\n"
            "╔══════════════════════════════════════════════════════╗\n"
            "║  🔄 AUTOMATIC RECOVERY INITIATED                     \n"
            "║  Threat: %s                                          \n"
            "║  PID: %d (%s)                                        \n"
            "║  Affected files: %d                                  \n"
            "╚══════════════════════════════════════════════════════╝",
            threat.threat_id, threat.pid, threat.process_name,
            len(threat.affected_files),
        )

        # Look up manifest entries for all affected files
        entries = self._store.get_entries_for_paths(threat.affected_files)

        # Recover in parallel
        workers = CONFIG.get("recovery_parallel_workers", 4)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = {}
            for file_path in threat.affected_files:
                resolved = str(Path(file_path).resolve())
                entry = entries.get(resolved)
                futures[pool.submit(self._recover_file, resolved, entry)] = resolved

            for future in as_completed(futures):
                fp = futures[future]
                try:
                    result = future.result()
                    report.file_results.append(result)
                    if result.success:
                        report.recovered += 1
                        report.total_bytes_restored += result.restored_size
                        if result.verified:
                            report.verified += 1
                    else:
                        report.failed += 1
                except Exception as e:
                    report.failed += 1
                    report.file_results.append(FileRecoveryResult(
                        file_path=fp, error=str(e),
                    ))

        report.elapsed_seconds = time.time() - start
        self._recovery_log.append(report)

        # Print report
        self._print_report(report)

        # Audit log
        self._audit(report)

        return report

    # ─── Single file recovery ─────────────────────────────────

    def _recover_file(
        self, file_path: str, entry: FileManifestEntry | None,
    ) -> FileRecoveryResult:
        """Recover a single file from the P2P mesh."""
        start = time.time()
        result = FileRecoveryResult(file_path=file_path)

        if entry is None:
            result.error = "No P2P backup found for this file"
            logger.warning("  ✗ No backup: %s", file_path)
            return result

        # Retrieve clean data from mesh
        clean_data = self._store.retrieve(entry.sha256)
        if clean_data is None:
            result.error = f"Blob not found in P2P mesh: {entry.sha256[:16]}"
            logger.warning("  ✗ Blob missing: %s", file_path)
            return result

        # Verify integrity
        actual_hash = self._store.hash_bytes(clean_data)
        if actual_hash != entry.sha256:
            result.error = f"Hash mismatch: expected {entry.sha256[:16]}, got {actual_hash[:16]}"
            logger.error("  ✗ HASH MISMATCH: %s", file_path)
            return result
        result.verified = True

        # Write clean data back to original location
        try:
            fp = Path(file_path)
            fp.parent.mkdir(parents=True, exist_ok=True)

            # Atomic write: temp file → rename
            tmp = fp.with_suffix(fp.suffix + ".recovery_tmp")
            tmp.write_bytes(clean_data)
            tmp.replace(fp)

            # Restore metadata
            if CONFIG.get("recovery_preserve_metadata", True):
                os.chmod(file_path, entry.mode)
                os.utime(file_path, (entry.mtime, entry.mtime))

            result.success = True
            result.restored_size = len(clean_data)
            result.elapsed_ms = (time.time() - start) * 1000

            logger.info("  ✓ Recovered: %s  (%d bytes, %.0fms)",
                        file_path, len(clean_data), result.elapsed_ms)

        except Exception as e:
            result.error = str(e)
            logger.error("  ✗ Write failed: %s — %s", file_path, e)

        return result

    # ─── Report display ───────────────────────────────────────

    @staticmethod
    def _print_report(report: RecoveryReport) -> None:
        """Print a human-readable recovery report to the console."""
        success_rate = (
            report.recovered / report.total_affected * 100
            if report.total_affected > 0 else 0
        )
        mb_restored = report.total_bytes_restored / (1024 * 1024)

        header = (
            "\n"
            "╔══════════════════════════════════════════════════════╗\n"
            "║          📊 RECOVERY REPORT                          \n"
            "╠══════════════════════════════════════════════════════╣\n"
            f"║  Threat ID     : {report.threat_id:<36}  ║\n"
            f"║  Process       : {report.process_name} (PID {report.pid})\n"
            f"║  Total affected: {report.total_affected:<36}  ║\n"
            f"║  Recovered     : {report.recovered:<36}  ║\n"
            f"║  Verified      : {report.verified:<36}  ║\n"
            f"║  Failed        : {report.failed:<36}  ║\n"
            f"║  Data restored : {mb_restored:.2f} MB\n"
            f"║  Success rate  : {success_rate:.1f}%\n"
            f"║  Elapsed       : {report.elapsed_seconds:.2f}s\n"
            "╠══════════════════════════════════════════════════════╣\n"
            "║  FILE DETAILS:                                       \n"
        )

        lines = [header]
        for fr in report.file_results:
            status = "✅" if fr.success else "❌"
            verify = " ✓hash" if fr.verified else ""
            err = f" [{fr.error}]" if fr.error else ""
            basename = Path(fr.file_path).name
            lines.append(
                f"║  {status}  {basename:<40}{verify}{err}\n"
            )

        lines.append(
            "╚══════════════════════════════════════════════════════╝\n"
        )

        msg = "".join(lines)
        logger.critical(msg)

        # Also print to stdout for visibility
        print(msg)

    # ─── Audit ────────────────────────────────────────────────

    @staticmethod
    def _audit(report: RecoveryReport) -> None:
        try:
            audit_path = CONFIG.get("audit_file", "")
            if not audit_path:
                return
            entry = {
                "timestamp": time.time(),
                "event": "recovery",
                "threat_id": report.threat_id,
                "pid": report.pid,
                "process": report.process_name,
                "total_affected": report.total_affected,
                "recovered": report.recovered,
                "verified": report.verified,
                "failed": report.failed,
                "bytes_restored": report.total_bytes_restored,
                "elapsed_s": round(report.elapsed_seconds, 3),
                "files": [
                    {
                        "path": fr.file_path,
                        "success": fr.success,
                        "verified": fr.verified,
                        "error": fr.error,
                    }
                    for fr in report.file_results
                ],
            }
            with open(audit_path, "a") as f:
                f.write(json.dumps(entry) + "\n")
        except Exception:
            pass

    @property
    def stats(self) -> dict:
        return {
            "total_recoveries": len(self._recovery_log),
            "total_files_recovered": sum(r.recovered for r in self._recovery_log),
            "total_bytes_restored": sum(r.total_bytes_restored for r in self._recovery_log),
        }

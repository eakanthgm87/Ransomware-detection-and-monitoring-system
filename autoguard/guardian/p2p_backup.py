"""
VaultShield AutoGuard — P2P Backup Store
==========================================
Content-addressed (SHA-256) local + mesh storage.
Stores clean file copies BEFORE any attack happens so recovery
can pull verified originals from the mesh.

Uses a localhost mock mesh that behaves like libp2p:
  • store(file_path)  → hash, stores content by SHA-256
  • retrieve(sha256)  → bytes | None
  • has(sha256)       → bool
  • manifest()        → dict  {filepath → {hash, size, mtime, mode}}
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import stat
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .config import CONFIG

logger = logging.getLogger("guardian.p2p")

# ═══════════════════════════════════════════════════════════════
# DATA CLASSES
# ═══════════════════════════════════════════════════════════════

@dataclass
class FileManifestEntry:
    """Metadata for one backed-up file."""
    file_path: str
    sha256: str
    size: int
    mtime: float
    mode: int
    backed_up_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "file_path": self.file_path,
            "sha256": self.sha256,
            "size": self.size,
            "mtime": self.mtime,
            "mode": self.mode,
            "backed_up_at": self.backed_up_at,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "FileManifestEntry":
        return cls(**d)


# ═══════════════════════════════════════════════════════════════
# P2P BACKUP STORE
# ═══════════════════════════════════════════════════════════════

class P2PBackupStore:
    """
    Content-addressed file store that simulates a P2P mesh on localhost.

    Storage layout:
        <p2p_store_dir>/
            blobs/<first-2-hex>/<sha256>    ← raw file content
            manifest.json                   ← {filepath → FileManifestEntry}
    """

    def __init__(self, store_dir: str | None = None):
        self._root = Path(store_dir or CONFIG["p2p_store_dir"])
        self._blobs = self._root / "blobs"
        self._manifest_path = self._root / "manifest.json"
        self._root.mkdir(parents=True, exist_ok=True)
        self._blobs.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._manifest: dict[str, FileManifestEntry] = {}
        self._load_manifest()

        logger.info(
            "P2P store ready: %s  (%d files in manifest)",
            self._root, len(self._manifest),
        )

    # ─── Manifest persistence ─────────────────────────────────

    def _load_manifest(self) -> None:
        if self._manifest_path.exists():
            try:
                raw = json.loads(self._manifest_path.read_text())
                self._manifest = {
                    k: FileManifestEntry.from_dict(v)
                    for k, v in raw.items()
                }
            except Exception as e:
                logger.warning("Manifest load failed, starting fresh: %s", e)
                self._manifest = {}

    def _save_manifest(self) -> None:
        try:
            data = {k: v.to_dict() for k, v in self._manifest.items()}
            tmp = self._manifest_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, indent=2))
            tmp.replace(self._manifest_path)
        except Exception as e:
            logger.error("Manifest save failed: %s", e)

    # ─── Blob storage ─────────────────────────────────────────

    def _blob_path(self, sha256: str) -> Path:
        return self._blobs / sha256[:2] / sha256

    @staticmethod
    def hash_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def hash_file(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()

    # ─── Public API ───────────────────────────────────────────

    def store(self, file_path: str) -> FileManifestEntry | None:
        """
        Read a file, hash it, store the content by SHA-256.
        Returns the manifest entry, or None on error.
        """
        try:
            fp = Path(file_path)
            if not fp.is_file():
                return None

            data = fp.read_bytes()
            sha = self.hash_bytes(data)
            st = fp.stat()

            blob = self._blob_path(sha)
            blob.parent.mkdir(parents=True, exist_ok=True)

            if not blob.exists():
                tmp = blob.with_suffix(".tmp")
                tmp.write_bytes(data)
                tmp.replace(blob)

            entry = FileManifestEntry(
                file_path=str(fp.resolve()),
                sha256=sha,
                size=len(data),
                mtime=st.st_mtime,
                mode=st.st_mode,
            )

            with self._lock:
                self._manifest[entry.file_path] = entry
                self._save_manifest()

            return entry

        except Exception as e:
            logger.error("P2P store failed for %s: %s", file_path, e)
            return None

    def retrieve(self, sha256: str) -> bytes | None:
        """Retrieve raw bytes by SHA-256 hash from the mesh."""
        blob = self._blob_path(sha256)
        if blob.exists():
            return blob.read_bytes()
        return None

    def has(self, sha256: str) -> bool:
        return self._blob_path(sha256).exists()

    def get_entry(self, file_path: str) -> FileManifestEntry | None:
        """Look up the manifest entry for a file path."""
        resolved = str(Path(file_path).resolve())
        return self._manifest.get(resolved)

    def get_entries_for_paths(self, paths: list[str]) -> dict[str, FileManifestEntry]:
        """Look up manifest entries for multiple file paths."""
        result = {}
        for p in paths:
            resolved = str(Path(p).resolve())
            entry = self._manifest.get(resolved)
            if entry:
                result[resolved] = entry
        return result

    @property
    def manifest(self) -> dict[str, FileManifestEntry]:
        return dict(self._manifest)

    # ─── Bulk operations ──────────────────────────────────────

    def backup_directory(self, dir_path: str, recursive: bool = True) -> dict:
        """
        Pre-scan and backup every file in a directory to the P2P mesh.
        Returns summary statistics.
        """
        dp = Path(dir_path)
        if not dp.is_dir():
            logger.error("Not a directory: %s", dir_path)
            return {"error": f"Not a directory: {dir_path}"}

        files = list(dp.rglob("*") if recursive else dp.glob("*"))
        files = [f for f in files if f.is_file()]

        stored = 0
        skipped = 0
        errors = 0
        total_bytes = 0

        logger.info(
            "╔══════════════════════════════════════════════════╗\n"
            "║  P2P PREEMPTIVE BACKUP — %d files to process     \n"
            "╚══════════════════════════════════════════════════╝",
            len(files),
        )

        with ThreadPoolExecutor(max_workers=CONFIG["recovery_parallel_workers"]) as pool:
            futures = {pool.submit(self.store, str(f)): f for f in files}
            for future in as_completed(futures):
                fpath = futures[future]
                try:
                    entry = future.result()
                    if entry:
                        stored += 1
                        total_bytes += entry.size
                    else:
                        skipped += 1
                except Exception:
                    errors += 1

        summary = {
            "directory": str(dp),
            "total_files": len(files),
            "stored": stored,
            "skipped": skipped,
            "errors": errors,
            "total_bytes": total_bytes,
            "manifest_size": len(self._manifest),
        }
        logger.info(
            "P2P backup complete: %d stored, %d skipped, %d errors  (%.1f MB)",
            stored, skipped, errors, total_bytes / (1024 * 1024),
        )
        return summary

    # ─── Stats ────────────────────────────────────────────────

    @property
    def stats(self) -> dict:
        total_size = sum(e.size for e in self._manifest.values())
        return {
            "total_files": len(self._manifest),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
            "store_path": str(self._root),
            "blob_count": sum(
                1
                for d in self._blobs.iterdir()
                if d.is_dir()
                for _ in d.iterdir()
            ) if self._blobs.exists() else 0,
        }

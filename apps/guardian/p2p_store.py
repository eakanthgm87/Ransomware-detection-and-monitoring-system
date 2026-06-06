"""
VaultShield — P2P Store Service (Backend Integration)
======================================================
Lightweight wrapper around the autoguard P2P backup store.
Provides store_folder() and retrieve() for the Django views.
"""

import hashlib
import json
import logging
import os
import threading
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed

from django.conf import settings

logger = logging.getLogger(__name__)

P2P_STORE_DIR = Path(settings.BASE_DIR) / "data" / "p2p_store"
MANIFEST_PATH = P2P_STORE_DIR / "manifest.json"
BLOBS_DIR = P2P_STORE_DIR / "blobs"


class P2PStoreService:
    """Content-addressed file backup for P2P mesh recovery."""

    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self._initialized = True
        P2P_STORE_DIR.mkdir(parents=True, exist_ok=True)
        BLOBS_DIR.mkdir(parents=True, exist_ok=True)
        self._manifest: dict[str, dict] = {}
        self._load_manifest()
        logger.info("P2P Store initialized: %d files in manifest", len(self._manifest))

    def _load_manifest(self):
        if MANIFEST_PATH.exists():
            try:
                self._manifest = json.loads(MANIFEST_PATH.read_text())
            except Exception:
                self._manifest = {}

    def _save_manifest(self):
        try:
            tmp = MANIFEST_PATH.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._manifest, indent=2))
            tmp.replace(MANIFEST_PATH)
        except Exception as e:
            logger.error("Manifest save failed: %s", e)

    @staticmethod
    def _hash_file(path: str) -> str:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(8192):
                h.update(chunk)
        return h.hexdigest()

    def _blob_path(self, sha256: str) -> Path:
        return BLOBS_DIR / sha256[:2] / sha256

    def store_file(self, file_path: str) -> dict | None:
        """Store a single file by SHA-256."""
        try:
            fp = Path(file_path)
            if not fp.is_file():
                return None
            sha = self._hash_file(str(fp))
            blob = self._blob_path(sha)
            blob.parent.mkdir(parents=True, exist_ok=True)
            if not blob.exists():
                import shutil
                shutil.copy2(str(fp), str(blob))
            st = fp.stat()
            entry = {
                "file_path": str(fp.resolve()),
                "sha256": sha,
                "size": st.st_size,
                "mtime": st.st_mtime,
                "mode": st.st_mode,
            }
            self._manifest[str(fp.resolve())] = entry
            return entry
        except Exception as e:
            logger.warning("Store failed for %s: %s", file_path, e)
            return None

    def store_folder(self, dir_path: str, recursive: bool = True) -> dict:
        """Backup all files in a directory."""
        dp = Path(dir_path)
        if not dp.is_dir():
            return {"error": f"Not a directory: {dir_path}"}
        files = list(dp.rglob("*") if recursive else dp.glob("*"))
        files = [f for f in files if f.is_file()]
        processed = 0
        errors = 0
        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = {pool.submit(self.store_file, str(f)): f for f in files}
            for future in as_completed(futures):
                try:
                    result = future.result()
                    if result:
                        processed += 1
                except Exception:
                    errors += 1
        self._save_manifest()
        return {
            "files_processed": processed,
            "errors": errors,
            "total_in_manifest": len(self._manifest),
        }

    def retrieve(self, sha256: str) -> bytes | None:
        """Get file contents by hash."""
        blob = self._blob_path(sha256)
        if blob.exists():
            return blob.read_bytes()
        return None

    def get_entry(self, file_path: str) -> dict | None:
        resolved = str(Path(file_path).resolve())
        return self._manifest.get(resolved)

    @property
    def stats(self) -> dict:
        total_size = sum(e.get("size", 0) for e in self._manifest.values())
        return {
            "total_files": len(self._manifest),
            "total_size_bytes": total_size,
            "total_size_mb": round(total_size / (1024 * 1024), 2),
        }

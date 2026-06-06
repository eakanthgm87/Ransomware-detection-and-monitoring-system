"""
VaultShield Guardian — P2P Network Module
===========================================
Content-addressed storage, peer discovery (mDNS / bootstrap),
DHT-based file lookup, and QUIC-style transfer protocol.

For testing, supports local-only mode where peers share a
common directory of known clean files.

Implements:
    - Peer discovery via mDNS (simulated) or bootstrap nodes
    - Content-addressed storage (SHA-256 indexed)
    - Request/response: "I need clean content for file X with hash Y"
    - Local-only testing mode
    - Peer reputation tracking
"""

import asyncio
import hashlib
import json
import logging
import os
import socket
import struct
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

from .guardian_config import GUARDIAN_CONFIG

logger = logging.getLogger("guardian.p2p")


# ═══════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════

@dataclass
class PeerNode:
    """Represents a P2P peer in the network."""
    peer_id: str
    address: str
    port: int
    public_key: str = ""
    last_seen: float = 0.0
    status: str = "unknown"     # online, offline, syncing
    chunk_count: int = 0
    metadata: dict = field(default_factory=dict)


@dataclass
class PeerReputation:
    """Reputation metrics for a peer."""
    peer_id: str
    total_requests: int = 0
    successful_responses: int = 0
    failed_responses: int = 0
    avg_latency_ms: float = 0.0
    penalty_score: float = 0.0

    @property
    def reliability(self) -> float:
        if self.total_requests == 0:
            return 0.5
        success_rate = self.successful_responses / max(self.total_requests, 1)
        latency_factor = max(0.0, 1.0 - (self.avg_latency_ms / 5000))
        penalty = min(self.penalty_score * 0.1, 0.5)
        return max(0.0, min(1.0,
            success_rate * 0.6 + latency_factor * 0.3 + 0.1 - penalty
        ))

    def record_success(self, latency_ms: float) -> None:
        self.total_requests += 1
        self.successful_responses += 1
        n = self.successful_responses
        self.avg_latency_ms = (self.avg_latency_ms * (n - 1) + latency_ms) / n

    def record_failure(self) -> None:
        self.total_requests += 1
        self.failed_responses += 1
        self.penalty_score += 0.5


@dataclass
class FileRecord:
    """A record of a clean file stored in the P2P network."""
    file_path: str
    sha256_hash: str
    size: int
    stored_at: float
    peer_id: str = ""


@dataclass
class ChunkTransferResult:
    """Result of a P2P file transfer."""
    success: bool
    file_path: str
    sha256_hash: str
    data: Optional[bytes] = None
    source_peer: str = ""
    latency_ms: float = 0.0
    error: str = ""


# ═══════════════════════════════════════════════════════════════
# CONTENT-ADDRESSED STORE
# ═══════════════════════════════════════════════════════════════

class ContentAddressedStore:
    """
    Content-addressed file storage using SHA-256 hashes.
    Files are stored as: <store_dir>/<sha256_hash_prefix>/<sha256_hash>
    """

    def __init__(self, store_dir: Optional[str] = None):
        self._store_dir = Path(
            store_dir or GUARDIAN_CONFIG["P2P_LOCAL_STORE_DIR"]
        )
        self._store_dir.mkdir(parents=True, exist_ok=True)
        self._index: dict[str, FileRecord] = {}
        self._lock = threading.Lock()
        self._rebuild_index()

    def _rebuild_index(self) -> None:
        """Rebuild the in-memory index from disk."""
        for subdir in self._store_dir.iterdir():
            if subdir.is_dir():
                for f in subdir.iterdir():
                    if f.is_file():
                        self._index[f.name] = FileRecord(
                            file_path="",  # Not tracked by hash alone
                            sha256_hash=f.name,
                            size=f.stat().st_size,
                            stored_at=f.stat().st_mtime,
                        )

    def store(self, data: bytes, original_path: str = "") -> str:
        """Store content and return its SHA-256 hash."""
        sha256 = hashlib.sha256(data).hexdigest()
        prefix = sha256[:4]
        target_dir = self._store_dir / prefix
        target_dir.mkdir(exist_ok=True)
        target_file = target_dir / sha256
        target_file.write_bytes(data)

        with self._lock:
            self._index[sha256] = FileRecord(
                file_path=original_path,
                sha256_hash=sha256,
                size=len(data),
                stored_at=time.time(),
            )

        logger.debug("Stored content: %s (%d bytes)", sha256[:16], len(data))
        return sha256

    def retrieve(self, sha256_hash: str) -> Optional[bytes]:
        """Retrieve content by SHA-256 hash."""
        prefix = sha256_hash[:4]
        target = self._store_dir / prefix / sha256_hash
        if target.exists():
            return target.read_bytes()
        return None

    def has(self, sha256_hash: str) -> bool:
        """Check if content exists."""
        return sha256_hash in self._index

    def list_hashes(self) -> list:
        """Return all stored hashes."""
        return list(self._index.keys())

    def get_record(self, sha256_hash: str) -> Optional[FileRecord]:
        """Get the file record for a hash."""
        return self._index.get(sha256_hash)

    def store_directory(self, dir_path: str, recursive: bool = True) -> dict:
        """
        Pre-scan and store all files in a directory.
        Returns summary of what was stored.
        """
        root = Path(dir_path)
        if not root.is_dir():
            return {"error": f"Not a directory: {dir_path}"}

        stored = 0
        errors = 0
        pattern = root.rglob("*") if recursive else root.glob("*")

        for fpath in pattern:
            if not fpath.is_file():
                continue
            if fpath.name.startswith("."):
                continue
            try:
                data = fpath.read_bytes()
                self.store(data, str(fpath))
                stored += 1
            except Exception as e:
                errors += 1
                logger.debug("Failed to store %s: %s", fpath, e)

        return {
            "directory": dir_path,
            "files_stored": stored,
            "errors": errors,
            "total_in_store": len(self._index),
        }


# ═══════════════════════════════════════════════════════════════
# PATH → HASH MAPPING (for recovery lookup)
# ═══════════════════════════════════════════════════════════════

class PathHashRegistry:
    """
    Maps file paths to their known clean SHA-256 hashes.
    Used during recovery to know what hash to request from peers.
    """

    def __init__(self, registry_file: str = "data/path_hash_registry.json"):
        self._registry_file = Path(registry_file)
        self._registry: dict[str, str] = {}
        self._lock = threading.Lock()
        self._load()

    def _load(self) -> None:
        try:
            if self._registry_file.exists():
                self._registry = json.loads(self._registry_file.read_text())
        except Exception:
            self._registry = {}

    def _save(self) -> None:
        try:
            self._registry_file.parent.mkdir(parents=True, exist_ok=True)
            self._registry_file.write_text(json.dumps(self._registry, indent=2))
        except Exception as e:
            logger.error("Registry save failed: %s", e)

    def register(self, file_path: str, sha256_hash: str) -> None:
        """Register a clean hash for a file path."""
        with self._lock:
            self._registry[file_path] = sha256_hash
            self._save()

    def get_hash(self, file_path: str) -> Optional[str]:
        """Get the known clean hash for a file path."""
        return self._registry.get(file_path)

    def register_directory(self, dir_path: str, recursive: bool = True) -> int:
        """Register all files in a directory."""
        root = Path(dir_path)
        if not root.is_dir():
            return 0

        count = 0
        pattern = root.rglob("*") if recursive else root.glob("*")
        for fpath in pattern:
            if not fpath.is_file() or fpath.name.startswith("."):
                continue
            try:
                data = fpath.read_bytes()
                sha256 = hashlib.sha256(data).hexdigest()
                self.register(str(fpath), sha256)
                count += 1
            except Exception:
                pass

        self._save()
        return count

    def get_all(self) -> dict:
        return dict(self._registry)


# ═══════════════════════════════════════════════════════════════
# P2P MESH NETWORK
# ═══════════════════════════════════════════════════════════════

class P2PNetwork:
    """
    P2P mesh network for distributed file backup and recovery.

    Features:
        - Peer discovery: mDNS for LAN, bootstrap nodes for WAN
        - Content-addressed storage (store clean files by SHA-256)
        - Simple request/response protocol
        - Local-only mode for testing
        - Peer reputation tracking
    """

    def __init__(
        self,
        port: Optional[int] = None,
        node_id: Optional[str] = None,
        local_mode: bool = True,
    ):
        self.port = port or GUARDIAN_CONFIG["P2P_PORT"]
        self.node_id = node_id or GUARDIAN_CONFIG.get("P2P_NODE_ID") or (
            hashlib.blake2b(os.urandom(32), digest_size=16).hexdigest()
        )
        self.local_mode = local_mode

        # Subsystems
        self.store = ContentAddressedStore()
        self.registry = PathHashRegistry()
        self.peers: dict[str, PeerNode] = {}
        self._reputations: dict[str, PeerReputation] = {}
        self._lock = threading.Lock()
        self._running = False
        self._server_thread: Optional[threading.Thread] = None

        logger.info(
            "P2P Network initialized: node=%s port=%d local_mode=%s",
            self.node_id[:12], self.port, local_mode,
        )

    # ───────────────────────────────────────────────────────
    # LIFECYCLE
    # ───────────────────────────────────────────────────────

    def start(self) -> None:
        """Start the P2P network listener."""
        self._running = True
        self._server_thread = threading.Thread(
            target=self._run_server, daemon=True, name="p2p-server"
        )
        self._server_thread.start()
        logger.info("P2P network started on port %d", self.port)

    def stop(self) -> None:
        """Stop the P2P network."""
        self._running = False
        if self._server_thread:
            self._server_thread.join(timeout=5)
        logger.info("P2P network stopped")

    def _run_server(self) -> None:
        """Simple TCP server for chunk requests (local mode)."""
        try:
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.settimeout(1.0)
            server.bind(("0.0.0.0", self.port))
            server.listen(5)

            while self._running:
                try:
                    conn, addr = server.accept()
                    threading.Thread(
                        target=self._handle_peer_request,
                        args=(conn, addr),
                        daemon=True,
                    ).start()
                except socket.timeout:
                    continue
                except Exception as e:
                    if self._running:
                        logger.error("Server error: %s", e)
        except OSError as e:
            logger.warning("P2P server bind failed (port %d): %s", self.port, e)
        finally:
            try:
                server.close()
            except Exception:
                pass

    def _handle_peer_request(self, conn: socket.socket, addr: tuple) -> None:
        """Handle an incoming peer request."""
        try:
            conn.settimeout(10)
            raw = conn.recv(65536)
            if not raw:
                return

            request = json.loads(raw.decode())
            response = self._process_request(request)
            conn.sendall(json.dumps(response).encode())
        except Exception as e:
            logger.debug("Peer request handling error: %s", e)
        finally:
            conn.close()

    def _process_request(self, request: dict) -> dict:
        """Process a P2P request and return response."""
        action = request.get("action", "")

        if action == "get_chunk":
            sha256 = request.get("sha256_hash", "")
            data = self.store.retrieve(sha256)
            if data:
                return {
                    "status": "found",
                    "sha256_hash": sha256,
                    "data": data.hex(),  # Hex-encoded for JSON
                    "size": len(data),
                }
            return {"status": "not_found", "sha256_hash": sha256}

        elif action == "list_chunks":
            return {
                "status": "ok",
                "chunks": self.store.list_hashes()[:1000],
                "total": len(self.store.list_hashes()),
            }

        elif action == "ping":
            return {
                "status": "pong",
                "node_id": self.node_id,
                "chunks_available": len(self.store.list_hashes()),
            }

        return {"status": "unknown_action", "action": action}

    # ───────────────────────────────────────────────────────
    # PEER MANAGEMENT
    # ───────────────────────────────────────────────────────

    def add_peer(self, address: str, port: int, peer_id: str = "") -> PeerNode:
        """Add a peer to the network."""
        if not peer_id:
            peer_id = hashlib.blake2b(
                f"{address}:{port}".encode(), digest_size=16
            ).hexdigest()

        peer = PeerNode(
            peer_id=peer_id,
            address=address,
            port=port,
            last_seen=time.time(),
            status="online",
        )
        with self._lock:
            self.peers[peer_id] = peer

        logger.info("Peer added: %s at %s:%d", peer_id[:12], address, port)
        return peer

    def discover_peers(self) -> list:
        """
        Discover peers via mDNS (local mode) or bootstrap nodes.
        In local mode, returns known peers.
        """
        if self.local_mode:
            return list(self.peers.values())

        # Bootstrap node discovery
        discovered = []
        for bootstrap in GUARDIAN_CONFIG["P2P_BOOTSTRAP_NODES"]:
            try:
                host, port = bootstrap.split(":")
                result = self._send_request(host, int(port), {"action": "ping"})
                if result and result.get("status") == "pong":
                    peer = self.add_peer(host, int(port), result.get("node_id", ""))
                    peer.chunk_count = result.get("chunks_available", 0)
                    discovered.append(peer)
            except Exception as e:
                logger.debug("Bootstrap %s failed: %s", bootstrap, e)

        return discovered

    # ───────────────────────────────────────────────────────
    # FILE RETRIEVAL (for recovery)
    # ───────────────────────────────────────────────────────

    def request_file(
        self,
        file_path: str,
        expected_hash: str,
    ) -> ChunkTransferResult:
        """
        Request a clean copy of a file from the P2P network.

        Protocol:
            "I need clean content for file <path> with expected hash <hash>"

        Tries:
            1. Local content-addressed store
            2. Known peers (ranked by reputation)
        """
        start = time.monotonic()

        # Try local store first
        data = self.store.retrieve(expected_hash)
        if data:
            actual_hash = hashlib.sha256(data).hexdigest()
            if actual_hash == expected_hash:
                return ChunkTransferResult(
                    success=True,
                    file_path=file_path,
                    sha256_hash=expected_hash,
                    data=data,
                    source_peer="local",
                    latency_ms=(time.monotonic() - start) * 1000,
                )

        # Try peers (ranked by reputation)
        ranked_peers = sorted(
            self.peers.values(),
            key=lambda p: self._get_reputation(p.peer_id).reliability,
            reverse=True,
        )

        for peer in ranked_peers:
            try:
                result = self._send_request(peer.address, peer.port, {
                    "action": "get_chunk",
                    "sha256_hash": expected_hash,
                    "file_path": file_path,
                })

                if result and result.get("status") == "found":
                    raw_data = bytes.fromhex(result["data"])
                    actual_hash = hashlib.sha256(raw_data).hexdigest()

                    latency = (time.monotonic() - start) * 1000
                    if actual_hash == expected_hash:
                        self._get_reputation(peer.peer_id).record_success(latency)
                        return ChunkTransferResult(
                            success=True,
                            file_path=file_path,
                            sha256_hash=expected_hash,
                            data=raw_data,
                            source_peer=peer.peer_id[:12],
                            latency_ms=latency,
                        )
                    else:
                        # Hash mismatch — penalize peer
                        self._get_reputation(peer.peer_id).record_failure()
                        logger.warning(
                            "Hash mismatch from peer %s for %s",
                            peer.peer_id[:12], file_path,
                        )

            except Exception as e:
                self._get_reputation(peer.peer_id).record_failure()
                logger.debug("Peer %s request failed: %s", peer.peer_id[:12], e)

        return ChunkTransferResult(
            success=False,
            file_path=file_path,
            sha256_hash=expected_hash,
            error="No peer had the requested content",
            latency_ms=(time.monotonic() - start) * 1000,
        )

    def _send_request(self, host: str, port: int, request: dict) -> Optional[dict]:
        """Send a request to a peer and return the response."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(10)
            sock.connect((host, port))
            sock.sendall(json.dumps(request).encode())
            response = sock.recv(1048576)  # 1MB max
            sock.close()
            return json.loads(response.decode())
        except Exception as e:
            logger.debug("Request to %s:%d failed: %s", host, port, e)
            return None

    def _get_reputation(self, peer_id: str) -> PeerReputation:
        if peer_id not in self._reputations:
            self._reputations[peer_id] = PeerReputation(peer_id=peer_id)
        return self._reputations[peer_id]

    # ───────────────────────────────────────────────────────
    # PRE-SCAN: STORE CLEAN FILES
    # ───────────────────────────────────────────────────────

    def prescan_directory(self, dir_path: str) -> dict:
        """
        Pre-scan a directory: compute SHA-256 for every file,
        store in content-addressed storage, and register path→hash.
        """
        store_result = self.store.store_directory(dir_path)
        registry_count = self.registry.register_directory(dir_path)

        return {
            **store_result,
            "registry_entries": registry_count,
        }

    # ───────────────────────────────────────────────────────
    # STATUS
    # ───────────────────────────────────────────────────────

    def get_status(self) -> dict:
        return {
            "node_id": self.node_id[:12],
            "port": self.port,
            "local_mode": self.local_mode,
            "running": self._running,
            "total_peers": len(self.peers),
            "online_peers": sum(
                1 for p in self.peers.values() if p.status == "online"
            ),
            "stored_chunks": len(self.store.list_hashes()),
            "registry_entries": len(self.registry.get_all()),
            "peers": [
                {
                    "id": p.peer_id[:12],
                    "address": f"{p.address}:{p.port}",
                    "status": p.status,
                    "chunks": p.chunk_count,
                    "reputation": round(
                        self._get_reputation(p.peer_id).reliability, 3
                    ),
                }
                for p in self.peers.values()
            ],
        }

"""
VaultShield — P2P Manifest & Recovery Provenance Models
========================================================
Database tables for tracking chunk-to-peer distribution and
recovery audit trails. Does NOT modify any existing models.
"""

from django.db import models


class ChunkManifest(models.Model):
    """
    Records which chunk of which file was sent to which peer.
    Created during `vaultshield p2p store <folder>` pre-scan.

    One row per (file, chunk_index) — a file with 5 chunks has 5 rows.
    """
    file_path = models.CharField(max_length=1024, db_index=True)
    file_hash = models.CharField(max_length=128, help_text="BLAKE2b hash of the full file")
    chunk_hash = models.CharField(max_length=128, db_index=True)
    chunk_index = models.IntegerField(help_text="0-based position of this chunk in the file")
    chunk_size = models.IntegerField(help_text="Size of this chunk in bytes")
    peer_id = models.CharField(max_length=64, db_index=True)
    peer_address = models.CharField(max_length=256, help_text="host:port of the peer")
    stored_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        app_label = "guardian"
        db_table = "guardian_chunk_manifest"
        unique_together = ("file_path", "chunk_index")
        ordering = ["file_path", "chunk_index"]
        indexes = [
            models.Index(fields=["file_path", "chunk_hash"]),
            models.Index(fields=["peer_id"]),
        ]

    def __str__(self):
        return (
            f"{self.file_path} chunk[{self.chunk_index}] "
            f"→ {self.peer_id[:12]}@{self.peer_address}"
        )


class RecoveryProvenance(models.Model):
    """
    Audit trail recording exactly which peer served which chunk
    during a file recovery. Created during kill-switch recovery.
    """
    file_path = models.CharField(max_length=1024, db_index=True)
    chunk_hash = models.CharField(max_length=128)
    chunk_index = models.IntegerField()
    peer_id = models.CharField(max_length=64)
    peer_address = models.CharField(max_length=256)
    recovered_at = models.DateTimeField(auto_now_add=True)
    trigger_pid = models.IntegerField(default=0, help_text="PID that caused the recovery")
    success = models.BooleanField(default=True)
    latency_ms = models.FloatField(default=0.0, help_text="Time to fetch this chunk in ms")

    class Meta:
        app_label = "guardian"
        db_table = "guardian_recovery_provenance"
        ordering = ["file_path", "chunk_index"]
        indexes = [
            models.Index(fields=["file_path", "recovered_at"]),
            models.Index(fields=["trigger_pid"]),
        ]

    def __str__(self):
        return (
            f"{self.file_path} chunk[{self.chunk_index}] "
            f"← {self.peer_id[:12]} ({'OK' if self.success else 'FAIL'})"
        )

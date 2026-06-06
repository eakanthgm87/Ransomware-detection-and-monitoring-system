"""
VaultShield AutoGuard — Configuration
=======================================
Central configuration dictionary.  Modify thresholds, paths, and
P2P settings here.  Everything else reads from this module.
"""

import os
from pathlib import Path

# ─── Base directories ──────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
LOG_DIR  = BASE_DIR / "logs"
PID_FILE = DATA_DIR / "guardian.pid"

# Ensure dirs exist
DATA_DIR.mkdir(parents=True, exist_ok=True)
LOG_DIR.mkdir(parents=True, exist_ok=True)

# ═══════════════════════════════════════════════════════════════
# MASTER CONFIGURATION
# ═══════════════════════════════════════════════════════════════

CONFIG: dict = {

    # ── Protected paths (populated at runtime via CLI) ────────
    "protected_paths": [],

    # ── Detection thresholds ──────────────────────────────────
    #  If ANY process modifies between 7-10 files within 1 second
    #  → immediately classify as ransomware.
    "detection_window_seconds": 1.0,
    "file_count_threshold_min": 7,
    "file_count_threshold_max": 10,

    # High-entropy threshold (Shannon entropy 0–8).
    # Files above this are *likely* encrypted.  Used as a
    # secondary signal, NOT the primary trigger.
    "entropy_threshold": 7.2,

    # ── Kill switch ───────────────────────────────────────────
    "kill_enabled": True,
    "dry_run": False,           # True → log but don't kill
    "block_executable": True,   # chmod -x the binary after kill

    # Safety: never kill these PIDs / process names
    "protected_pids": {0, 1},
    "protected_processes": {
        "systemd", "init", "sshd", "bash", "zsh", "fish",
        "python3", "python", "code", "gnome-shell", "Xorg",
        "dockerd", "containerd", "kworker",
    },

    # ── P2P mesh settings ─────────────────────────────────────
    "p2p_port": 9876,
    "p2p_store_dir": str(DATA_DIR / "p2p_store"),
    "p2p_replication_factor": 2,     # min copies on mesh
    "p2p_chunk_size": 1 * 1024 * 1024,  # 1 MB chunks

    # ── Recovery ──────────────────────────────────────────────
    "recovery_parallel_workers": 4,
    "recovery_verify_hash": True,
    "recovery_preserve_metadata": True,

    # ── Logging ───────────────────────────────────────────────
    "log_file": str(LOG_DIR / "guardian.log"),
    "audit_file": str(LOG_DIR / "audit.jsonl"),
    "log_level": "DEBUG",
    "console_log_level": "INFO",

    # ── Daemon ────────────────────────────────────────────────
    "poll_interval": 0.1,       # seconds between event batches
    "watchdog_recursive": True,

    # ── File type allowlist (never flag these as threats) ─────
    "safe_extensions": {
        ".log", ".tmp", ".swp", ".swo", ".lock", ".pid",
        ".pyc", ".pyo", "__pycache__",
    },

    # ── Canary honeypot settings ──────────────────────────────
    "canary_count_per_dir": 3,
    "canary_templates": [
        "Q4_Financial_Report_{id}",
        "Employee_Records_{id}",
        "Invoice_{id}",
        "Contract_Draft_{id}",
        "Budget_2024_{id}",
    ],
    "canary_extensions": [".docx", ".xlsx", ".pdf", ".txt", ".csv"],
}

"""
VaultShield Guardian — Configuration
======================================
Central configuration dictionary for the entire Guardian system.
All detection thresholds, P2P settings, and daemon parameters.

╔══════════════════════════════════════════════════════════════╗
║  PRIMARY TRIGGER: 10 file extension changes in < 5 seconds  ║
║  by ANY single process → immediate ransomware classification ║
╚══════════════════════════════════════════════════════════════╝
"""

import os
from pathlib import Path

# ═══════════════════════════════════════════════════════════════════
# MASTER CONFIGURATION
# ═══════════════════════════════════════════════════════════════════

GUARDIAN_CONFIG = {
    # ──────────────────────────────────────────────────────────
    # DETECTION THRESHOLDS (PRIMARY)
    # ──────────────────────────────────────────────────────────
    "EXTENSION_CHANGE_THRESHOLD": 10,       # Files with extension changes
    "EXTENSION_CHANGE_WINDOW_SECONDS": 5,   # Sliding window duration
    "HIGH_ENTROPY_THRESHOLD": 7.0,          # Shannon entropy > 7.0 = encrypted
    "HIGH_ENTROPY_MIN_WRITES": 5,           # Min high-entropy writes for alert
    "THREAT_CONFIDENCE_THRESHOLD": 0.85,    # Aggregate score to trigger kill

    # ──────────────────────────────────────────────────────────
    # MONITORED PATHS (user-configurable via CLI)
    # ──────────────────────────────────────────────────────────
    "MONITORED_PATHS": ["/data", "/documents"],
    "RECURSIVE_MONITORING": True,
    "IGNORE_PATTERNS": [
        "*.tmp", "*.swp", "*.swo", "*~", "*.pyc", ".DS_Store",
        "Thumbs.db", "*.lock", "*.log", "*.pid",
    ],

    # ──────────────────────────────────────────────────────────
    # KILL SWITCH
    # ──────────────────────────────────────────────────────────
    "KILL_SWITCH_ENABLED": True,
    "DRY_RUN": False,
    "MIN_SAFE_PID": 100,                    # Never kill PIDs below this
    "PROTECTED_PROCESSES": [
        "systemd", "init", "kthreadd", "sshd", "dbus-daemon",
        "NetworkManager", "Xorg", "gdm", "lightdm",
        "dockerd", "containerd",
    ],
    "ALLOWLISTED_PROCESSES": [
        "python", "python3", "node", "code", "vim", "nano",
        "bash", "zsh", "fish", "git", "ssh",
    ],
    "BLOCKLIST_FILE": "data/guardian_blocklist.json",

    # ──────────────────────────────────────────────────────────
    # P2P NETWORK
    # ──────────────────────────────────────────────────────────
    "P2P_PORT": 9000,
    "P2P_BOOTSTRAP_NODES": [],              # List of "host:port" strings
    "P2P_MDNS_ENABLED": True,
    "P2P_LOCAL_STORE_DIR": "data/p2p_store", # Content-addressed storage
    "P2P_NODE_ID": "",                       # Auto-generated if empty
    "P2P_MAX_CONNECTIONS": 50,

    # ──────────────────────────────────────────────────────────
    # RECOVERY
    # ──────────────────────────────────────────────────────────
    "RECOVERY_PARALLEL_WORKERS": 8,
    "RECOVERY_VERIFY_HASH": True,
    "RECOVERY_PRESERVE_METADATA": True,
    "LOCAL_SNAPSHOT_DIR": "data/snapshots",  # Fallback local snapshots

    # ──────────────────────────────────────────────────────────
    # LOGGING & AUDIT
    # ──────────────────────────────────────────────────────────
    "LOG_LEVEL": "INFO",
    "LOG_FILE": "logs/guardian.log",
    "AUDIT_LOG_FILE": "logs/guardian_audit.jsonl",
    "FORENSICS_LOG_FILE": "logs/guardian_forensics.jsonl",

    # ──────────────────────────────────────────────────────────
    # DAEMON
    # ──────────────────────────────────────────────────────────
    "PID_FILE": "data/guardian.pid",
    "BUFFER_DURATION_SECONDS": 3.0,
    "STATUS_CHECK_INTERVAL": 1.0,

    # ──────────────────────────────────────────────────────────
    # RANSOMWARE SIGNATURES
    # ──────────────────────────────────────────────────────────
    "SUSPICIOUS_EXTENSIONS": [
        ".enc", ".locked", ".crypt", ".encrypted", ".crypto",
        ".aes", ".rsa", ".cry", ".lock", ".wncry", ".wcry",
        ".cerber", ".locky", ".zepto", ".thor", ".aesir",
        ".zzzzz", ".micro", ".xxx", ".ttt", ".abc", ".ecc",
        ".WANNA", ".CRYPTED", ".CRAB", ".KRAB",
        ".basta", ".play", ".ech0raix",
    ],
    "RANSOMWARE_PROCESS_NAMES": [
        "encrypt", "lock", "decrypt", "ransom", "crypt", "locker",
        "wncry", "wannacry", "gandcrab", "sodinokibi", "revil",
        "lockbit", "conti", "ryuk", "maze", "darkside", "blackcat",
        "alphv", "hive", "notpetya", "petya", "cerber", "locky",
        "teslacrypt", "cryptowall", "cryptolocker", "phobos",
    ],
    "RANSOM_NOTE_FILENAMES": [
        "readme", "recover", "decrypt", "restore", "how_to",
        "!!!readme!!!", "help_decrypt", "how_to_decrypt",
        "your_files", "read_me", "ransom", "payment",
        "files_encrypted", "important", "unlock",
    ],
    "RANSOM_NOTE_EXTENSIONS": [".txt", ".html", ".htm", ".bmp", ".png", ".hta"],
}


def get_config() -> dict:
    """Return a copy of the master configuration."""
    return dict(GUARDIAN_CONFIG)


def update_config(**kwargs) -> None:
    """Update configuration at runtime."""
    for key, value in kwargs.items():
        key_upper = key.upper()
        if key_upper in GUARDIAN_CONFIG:
            GUARDIAN_CONFIG[key_upper] = value


def ensure_dirs():
    """Create required directories."""
    for key in ("P2P_LOCAL_STORE_DIR", "LOCAL_SNAPSHOT_DIR"):
        Path(GUARDIAN_CONFIG[key]).mkdir(parents=True, exist_ok=True)
    for key in ("LOG_FILE", "AUDIT_LOG_FILE", "FORENSICS_LOG_FILE", "PID_FILE"):
        Path(GUARDIAN_CONFIG[key]).parent.mkdir(parents=True, exist_ok=True)

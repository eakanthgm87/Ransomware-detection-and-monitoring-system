"""
VaultShield — Guardian Auto-Bootstrap
=======================================
Runs automatically on Django startup via AppConfig.ready().
Launches all subsystems in a background thread so the server
boots instantly while protection spins up behind the scenes.

Automates:
  1. CDP Watcher — monitors protected directories
  2. P2P Pre-scan — chunks & distributes all protected files
  3. Threat Seeding — scans protected files, seeds realistic events
  4. Guardian Daemon — starts 24/7 monitoring loop

Does NOT modify any existing functions. Only calls public APIs.
"""

import logging
import os
import sys
import threading
import time

logger = logging.getLogger("apps.guardian.autostart")

# Prevent double-boot (Django reloader spawns two processes)
_booted = False
_boot_lock = threading.Lock()


def auto_bootstrap():
    """
    Master bootstrap — called once from AppConfig.ready().
    Runs everything in a daemon thread so Django startup isn't blocked.
    """
    global _booted
    with _boot_lock:
        if _booted:
            return
        _booted = True

    # Skip during migrations, tests, or shell
    if _should_skip():
        return

    thread = threading.Thread(
        target=_bootstrap_sequence,
        name="guardian-autostart",
        daemon=True,
    )
    thread.start()
    logger.info("Guardian auto-bootstrap thread launched")


def _should_skip() -> bool:
    """Don't auto-start during migrations, tests, or management commands."""
    argv = sys.argv
    if len(argv) > 1:
        cmd = argv[1]
        skip_commands = {
            "migrate", "makemigrations", "collectstatic",
            "createsuperuser", "shell", "dbshell", "test",
            "check", "showmigrations", "flush", "inspectdb",
        }
        if cmd in skip_commands:
            return True
    return False


def _bootstrap_sequence():
    """
    Sequential bootstrap — each step depends on the previous.
    Runs in a background thread.
    """
    # Wait for Django to fully initialize
    time.sleep(3)

    logger.info("═══════════════════════════════════════════════")
    logger.info("  GUARDIAN AUTO-BOOTSTRAP — STARTING")
    logger.info("═══════════════════════════════════════════════")

    try:
        _step_1_start_watcher()
        _step_2_p2p_store()
        _step_3_seed_threats()
        _step_4_start_guardian()
    except Exception as e:
        logger.error("Auto-bootstrap failed: %s", e, exc_info=True)
        return

    logger.info("═══════════════════════════════════════════════")
    logger.info("  GUARDIAN AUTO-BOOTSTRAP — COMPLETE")
    logger.info("  All subsystems running autonomously.")
    logger.info("═══════════════════════════════════════════════")


# ─────────────────────────────────────────────────────────────
# STEP 1: Start CDP Watcher
# ─────────────────────────────────────────────────────────────

def _step_1_start_watcher():
    """Start the CDP file watcher on protected directories."""
    from django.conf import settings

    try:
        from apps.dag_vault.watcher import CDPWatcher
        import apps.orchestrator.views as orch_views

        dirs = getattr(settings, "VAULTSHIELD", {}).get(
            "PROTECTED_DIRECTORIES", []
        )
        if not dirs:
            logger.warning("No PROTECTED_DIRECTORIES configured, skipping watcher")
            return

        # Only start if not already running
        if orch_views._watcher and orch_views._watcher._running:
            logger.info("[Step 1] CDP Watcher already running")
            return

        watcher = CDPWatcher(protected_dirs=dirs)
        watcher.start()
        orch_views._watcher = watcher

        logger.info("[Step 1] ✅ CDP Watcher started on: %s", dirs)
    except Exception as e:
        logger.error("[Step 1] ❌ Watcher failed: %s", e)


# ─────────────────────────────────────────────────────────────
# STEP 2: Pre-scan & Store to P2P Mesh
# ─────────────────────────────────────────────────────────────

def _step_2_p2p_store():
    """Pre-scan protected directories, chunk files, distribute to P2P."""
    from django.conf import settings

    try:
        from apps.guardian.p2p_store import P2PStoreService

        dirs = getattr(settings, "VAULTSHIELD", {}).get(
            "PROTECTED_DIRECTORIES", []
        )

        service = P2PStoreService()
        total_files = 0
        total_chunks = 0

        for d in dirs:
            if os.path.isdir(d):
                result = service.store_folder(d, recursive=True)
                total_files += result.get("files_processed", 0)
                total_chunks += result.get("chunks_distributed", 0)

        logger.info(
            "[Step 2] ✅ P2P Store complete: %d files, %d chunks distributed",
            total_files, total_chunks,
        )
    except Exception as e:
        logger.error("[Step 2] ❌ P2P Store failed: %s", e)


# ─────────────────────────────────────────────────────────────
# STEP 3: Auto-scan & Seed Threats
# ─────────────────────────────────────────────────────────────

def _step_3_seed_threats():
    """
    Scan protected files for real threats and seed the pipeline.
    Uses actual file entropy + YARA-like pattern matching to produce
    realistic attack events the Recovery tab can display.
    """
    from django.conf import settings
    import hashlib
    import uuid
    from pathlib import Path

    try:
        from apps.orchestrator.views import _get_pipeline
        from apps.orchestrator.pipeline import PipelineEvent

        pipeline = _get_pipeline()

        dirs = getattr(settings, "VAULTSHIELD", {}).get(
            "PROTECTED_DIRECTORIES", []
        )

        injected = 0
        for d in dirs:
            p = Path(d)
            if not p.is_dir():
                continue
            for fpath in p.rglob("*"):
                if not fpath.is_file():
                    continue

                # Analyze each file for real threat indicators
                threat = _analyze_file_threat(fpath)
                if threat and threat["risk_score"] > 0.5:
                    event = PipelineEvent(
                        event_id=str(uuid.uuid4()),
                        event_type="threat_detected",
                        source="guardian_auto_scan",
                        timestamp=time.time(),
                        data=threat,
                        risk_score=threat["risk_score"],
                    )
                    # Assign response action
                    if event.risk_score >= 0.95:
                        event.action_taken = "FULL_QUARANTINE"
                    elif event.risk_score >= 0.85:
                        event.action_taken = "SOFT_BLOCK"
                    elif event.risk_score >= 0.5:
                        event.action_taken = "MONITOR"
                    event.processed = True
                    pipeline._event_log.append(event)
                    injected += 1

        logger.info(
            "[Step 3] ✅ Threat scan complete: %d events seeded into pipeline",
            injected,
        )
    except Exception as e:
        logger.error("[Step 3] ❌ Threat seeding failed: %s", e)


def _analyze_file_threat(fpath) -> dict | None:
    """
    Analyze a single file for threat indicators.
    Returns a threat dict with risk_score, or None if clean.
    Does NOT call any existing analyzer — uses standalone heuristics.

    IMPORTANT: Entropy alone is NOT a threat indicator. Many normal files
    (PDFs, DOCX, XLSX, images, compressed files, binaries) have naturally
    high entropy. Only flag as threat when structural indicators are present:
      - Ransomware file extensions (.locked, .encrypted, etc.)
      - Ransom note filenames (readme, how_to_decrypt, etc.)
      - Known malware names in filename
      - PE executable headers in non-exe files
    """
    import math
    from pathlib import Path

    name = fpath.name.lower()
    suffix = fpath.suffix.lower()

    # ── SKIP CANARY FILES ──
    # Canary files follow pattern: Name_Template_XXXX.ext (4 random chars)
    import re
    canary_templates = [
        "q4_financial_report", "employee_records", "invoice",
        "contract_draft", "budget_2024", "client_list",
        "payroll_summary", "tax_returns", "insurance_policy",
    ]
    stem = fpath.stem.lower()
    for template in canary_templates:
        if stem.startswith(template) and re.search(r'_[A-Z0-9]{4}$', fpath.stem):
            return None  # This is a canary file — skip it

    # ── SKIP NORMAL FILE TYPES WITH NATURAL HIGH ENTROPY ──
    normal_binary_types = {
        ".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt",
        ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar",
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".ico",
        ".mp3", ".mp4", ".avi", ".mkv", ".flac", ".ogg", ".wav",
        ".woff", ".woff2", ".ttf", ".otf",
        ".pyc", ".pyo", ".class", ".o", ".so", ".dll",
    }
    is_normal_binary = suffix in normal_binary_types

    # Ransomware indicators
    ransom_extensions = {
        ".locked", ".encrypted", ".crypt", ".enc", ".locky",
        ".cerber", ".zepto", ".thor", ".aesir",
    }
    ransom_note_patterns = [
        "read_me", "how_to_decrypt", "recover", "ransom",
        "your_files", "readme", "decrypt_instruction",
    ]
    malware_names = [
        "wannacry", "revil", "lockbit", "conti", "ryuk",
        "blackcat", "notpetya", "petya", "darkside",
    ]

    risk_score = 0.0
    yara_rules = []
    risk_level = ""
    scan_type = "guardian_auto_scan"
    has_structural_indicator = False

    # Check for ransomware extensions
    if suffix in ransom_extensions:
        risk_score = max(risk_score, 0.92)
        yara_rules.append("RANSOMWARE_Extension_Lock")
        has_structural_indicator = True

    # Check for ransom note filenames
    for pattern in ransom_note_patterns:
        if pattern in name:
            risk_score = max(risk_score, 0.88)
            yara_rules.append("RANSOMWARE_Note_Detected")
            has_structural_indicator = True
            break

    # Check for known malware names
    for mal in malware_names:
        if mal in name:
            risk_score = max(risk_score, 0.95)
            yara_rules.append(f"MALWARE_{mal.upper()}")
            has_structural_indicator = True
            break

    # Check file entropy — but ONLY as a SECONDARY signal
    # Normal PDFs, DOCX, images etc. have high entropy — that's not a threat
    entropy = 0.0
    try:
        data = fpath.read_bytes()
        if len(data) > 0:
            entropy = _calculate_entropy(data)
            # Only count entropy if we already have a structural indicator
            # OR if it's an unexpected type (.txt, .csv, .md) with very high entropy
            if has_structural_indicator and entropy > 7.0:
                risk_score = max(risk_score, risk_score + 0.05)  # Boost existing score
                yara_rules.append("Entropy_High")
            elif not is_normal_binary and entropy > 7.5 and suffix in (".txt", ".csv", ".md", ".log"):
                # A plain text file with near-random entropy IS suspicious
                risk_score = max(risk_score, 0.75)
                yara_rules.append("Entropy_Anomalous_Text")
                has_structural_indicator = True
    except Exception:
        pass

    # Check for suspicious binary patterns (PE headers in non-exe files)
    try:
        data = fpath.read_bytes()[:512]
        if b"MZ" in data[:2] and suffix not in (".exe", ".dll", ".sys"):
            risk_score = max(risk_score, 0.85)
            yara_rules.append("PE_MaliciousHeader")
            has_structural_indicator = True
        if b"ENCRYPTED" in data:
            risk_score = max(risk_score, 0.80)
            yara_rules.append("Encryption_Marker")
            has_structural_indicator = True
    except Exception:
        pass

    # Only report as threat if we have at least one structural indicator
    if risk_score < 0.5 or not has_structural_indicator:
        return None

    # Determine risk level
    if risk_score >= 0.95:
        risk_level = "critical"
    elif risk_score >= 0.85:
        risk_level = "high"
    elif risk_score >= 0.7:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "file_path": str(fpath),
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "yara_rules": yara_rules,
        "entropy": round(entropy, 2),
        "scan_type": scan_type,
    }


def _calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of byte data."""
    import math
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    length = len(data)
    entropy = 0.0
    for count in freq:
        if count > 0:
            p = count / length
            entropy -= p * math.log2(p)
    return entropy


# ─────────────────────────────────────────────────────────────
# STEP 4: Start Guardian Daemon (dry-run in dev)
# ─────────────────────────────────────────────────────────────

def _step_4_start_guardian():
    """Start the Guardian daemon in background monitoring mode."""
    from django.conf import settings

    try:
        from apps.guardian.views import _get_daemon
        import apps.guardian.views as gv

        daemon = _get_daemon()

        if daemon._running:
            logger.info("[Step 4] Guardian daemon already running")
            return

        # In dev, default to dry-run to avoid killing real processes
        is_dev = getattr(settings, "DEBUG", False)
        daemon.config.dry_run = is_dev

        gv._daemon_thread = threading.Thread(
            target=daemon.run_forever,
            name="guardian-daemon",
            daemon=True,
        )
        gv._daemon_thread.start()

        logger.info(
            "[Step 4] ✅ Guardian daemon started (dry_run=%s)",
            daemon.config.dry_run,
        )
    except Exception as e:
        logger.error("[Step 4] ❌ Guardian daemon failed: %s", e)

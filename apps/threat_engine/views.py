"""
Threat engine REST views — scan, detect, and display REAL threats only.

IMPORTANT: A file is only a "threat" if it has STRUCTURAL indicators:
  - Ransomware extension (.LOCKED, .encrypted, .crypt, etc.)
  - Ransom note filename (readme, how_to_decrypt, etc.)
  - Known malware name in filename
  - PE executable header in non-exe file

HIGH ENTROPY ALONE IS NOT A THREAT.
Canary files planted by the system are NEVER shown as threats.
"""

import logging
import math
import os
import re
import threading
import time
from pathlib import Path

from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

logger = logging.getLogger(__name__)

# ── Ransomware indicators ─────────────────────────────────────
RANSOMWARE_EXTENSIONS = {
    ".locked", ".encrypted", ".enc", ".crypt", ".crypto",
    ".locky", ".cerber", ".zepto", ".thor", ".aesir",
    ".wallet", ".onion", ".zzzzz", ".micro", ".xxx",
    ".ttt", ".ecc", ".ezz", ".exx", ".xtbl",
}

RANSOM_NOTE_PATTERNS = [
    "read_me", "how_to_decrypt", "decrypt_instruction",
    "your_files", "ransom", "help_recover", "restore_files",
    "!!!read_me", "help_decrypt",
]

MALWARE_NAMES = [
    "wannacry", "revil", "lockbit", "conti", "ryuk",
    "blackcat", "notpetya", "petya", "darkside",
]

CANARY_TEMPLATES = [
    "q4_financial_report", "employee_records", "invoice",
    "contract_draft", "budget_2024", "client_list",
    "payroll_summary", "tax_returns", "insurance_policy",
]

SAFE_HIGH_ENTROPY = {
    ".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls", ".ppt",
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".tar",
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp",
    ".mp3", ".mp4", ".avi", ".mkv", ".flac",
    ".woff", ".woff2", ".ttf", ".otf", ".bin",
    ".pyc", ".pyo", ".class", ".o", ".so", ".dll",
}


def _is_canary(fpath: Path) -> bool:
    """Check if a file is a system-planted canary."""
    stem = fpath.stem.lower()
    for t in CANARY_TEMPLATES:
        if stem.startswith(t) and re.search(r'_[A-Z0-9]{4}$', fpath.stem):
            return True
    return False


def _analyze_file(fpath: Path) -> dict | None:
    """
    Analyze a file for REAL threat indicators.
    Returns threat dict or None if the file is clean.
    Only flags files with STRUCTURAL indicators.
    """
    name = fpath.name.lower()
    suffix = fpath.suffix.lower()

    if _is_canary(fpath):
        return None

    risk_score = 0.0
    indicators = []
    has_structural = False

    # 1. Ransomware extension
    if suffix in RANSOMWARE_EXTENSIONS:
        risk_score = max(risk_score, 0.92)
        indicators.append(f"RANSOMWARE_Extension: {suffix}")
        has_structural = True

    # 2. Ransom note filename
    for pattern in RANSOM_NOTE_PATTERNS:
        if pattern in name:
            risk_score = max(risk_score, 0.88)
            indicators.append(f"RANSOMWARE_Note: {pattern}")
            has_structural = True
            break

    # 3. Known malware names
    for mal in MALWARE_NAMES:
        if mal in name:
            risk_score = max(risk_score, 0.95)
            indicators.append(f"MALWARE: {mal.upper()}")
            has_structural = True
            break

    # 4. PE header in non-exe file
    try:
        data = fpath.read_bytes()[:512]
        if b"MZ" in data[:2] and suffix not in (".exe", ".dll", ".sys", ".bin"):
            risk_score = max(risk_score, 0.85)
            indicators.append("PE_Header_In_NonExe")
            has_structural = True
    except Exception:
        pass

    if not has_structural or risk_score < 0.5:
        return None

    # Compute entropy as supplementary info
    entropy = 0.0
    try:
        data = fpath.read_bytes()[:8192]
        if data:
            freq = [0] * 256
            for b in data:
                freq[b] += 1
            length = len(data)
            entropy = -sum(
                (c / length) * math.log2(c / length)
                for c in freq if c > 0
            )
    except Exception:
        pass

    risk_level = (
        "critical" if risk_score >= 0.95
        else "high" if risk_score >= 0.85
        else "medium" if risk_score >= 0.7
        else "low"
    )

    return {
        "file_path": str(fpath),
        "risk_score": round(risk_score, 2),
        "risk_level": risk_level,
        "indicators": indicators,
        "entropy": round(entropy, 2),
        "size": fpath.stat().st_size if fpath.exists() else 0,
    }


# ═══════════════════════════════════════════════════════════════
# ACTIVE THREATS — only genuinely compromised files
# ═══════════════════════════════════════════════════════════════

class ActiveThreatsView(APIView):
    """
    GET /api/v1/threats/active/
    Scans protected directories and returns ONLY genuinely
    compromised files — NOT canary files, NOT normal files.
    """
    permission_classes = [AllowAny]

    def get(self, request):
        from django.conf import settings

        dirs = getattr(settings, "VAULTSHIELD", {}).get("PROTECTED_DIRECTORIES", [])
        threats = []

        for d in dirs:
            dp = Path(d)
            if not dp.is_dir():
                continue
            for fpath in dp.rglob("*"):
                if not fpath.is_file():
                    continue
                threat = _analyze_file(fpath)
                if threat:
                    threats.append({
                        "alert_id": f"threat-{hash(threat['file_path']) & 0xFFFFFFFF:08x}",
                        "severity": threat["risk_level"],
                        "category": ", ".join(threat["indicators"]),
                        "description": f"{threat['risk_level'].upper()}: {', '.join(threat['indicators'])}",
                        "risk_score": threat["risk_score"],
                        "file_path": threat["file_path"],
                        "affected_files": [threat["file_path"]],
                        "timestamp": time.time(),
                        "mitre_technique": "T1486" if threat["risk_score"] > 0.85 else "",
                    })

        return Response({
            "count": len(threats),
            "threats": threats,
        })


# ═══════════════════════════════════════════════════════════════
# SCAN FILE
# ═══════════════════════════════════════════════════════════════

class ScanFileView(APIView):
    """POST /api/v1/threats/scan/file/ — Scan a single file."""
    permission_classes = [AllowAny]

    def post(self, request):
        file_path = request.data.get("path")
        if not file_path:
            return Response({"error": "path is required"}, status=400)

        target = Path(file_path)
        if not target.exists():
            return Response({"error": f"File not found: {file_path}"}, status=404)

        threat = _analyze_file(target)
        if threat:
            return Response({
                "file": str(target),
                "aggregate_risk": threat["risk_score"],
                "risk_level": threat["risk_level"],
                "details": {
                    "indicators": threat["indicators"],
                    "entropy": threat["entropy"],
                },
            })
        else:
            return Response({
                "file": str(target),
                "aggregate_risk": 0.0,
                "risk_level": "clean",
                "details": {"indicators": [], "message": "No threats detected"},
            })


# ═══════════════════════════════════════════════════════════════
# SCAN DIRECTORY — starts continuous watching + P2P backup
# ═══════════════════════════════════════════════════════════════

class ScanDirectoryView(APIView):
    """
    POST /api/v1/threats/scan/directory/

    This does THREE things automatically:
      1. Scans all files for REAL threats (ransomware extensions, notes, malware)
      2. Backs up all clean files to P2P mesh
      3. Starts continuous monitoring (watcher) on the directory
    """
    permission_classes = [AllowAny]

    def post(self, request):
        dir_path = request.data.get("path")
        if not dir_path:
            return Response({"error": "path is required"}, status=400)

        target = Path(dir_path)
        if not target.is_dir():
            return Response({"error": f"Directory not found: {dir_path}"}, status=404)

        # ── Phase 1: Scan for real threats ────────────────────
        files_scanned = 0
        threats_found = []
        clean_files = []

        for fpath in target.rglob("*"):
            if not fpath.is_file():
                continue
            files_scanned += 1

            threat = _analyze_file(fpath)
            if threat:
                threats_found.append(threat)
            else:
                clean_files.append(str(fpath))

        # ── Phase 2: P2P backup of all files ──────────────────
        p2p_backed_up = 0
        try:
            from apps.guardian.p2p_store import P2PStoreService
            p2p = P2PStoreService()
            result = p2p.store_folder(str(target), recursive=True)
            p2p_backed_up = result.get("files_processed", 0)
            logger.info("P2P backup: %d files backed up from %s", p2p_backed_up, target)
        except Exception as e:
            logger.warning("P2P backup skipped: %s", e)

        # ── Phase 3: Start continuous watcher ─────────────────
        watcher_started = False
        try:
            import apps.orchestrator.views as orch_views
            if orch_views._watcher and orch_views._watcher._running:
                watcher_started = True
                logger.info("Watcher already running — monitoring active")
            else:
                from apps.dag_vault.watcher import CDPWatcher
                watcher = CDPWatcher(protected_dirs=[str(target)])
                watcher.start()
                orch_views._watcher = watcher
                watcher_started = True
                logger.info("Started continuous watcher on: %s", target)
        except Exception as e:
            logger.warning("Watcher start failed: %s", e)

        # ── Push real threats to pipeline for Recovery tab ─────
        for threat in threats_found:
            try:
                from apps.orchestrator.views import _get_pipeline
                from apps.orchestrator.pipeline import PipelineEvent
                import uuid
                pipeline = _get_pipeline()
                event = PipelineEvent(
                    event_id=str(uuid.uuid4()),
                    event_type="threat_detected",
                    source="directory_scan",
                    timestamp=time.time(),
                    data=threat,
                    risk_score=threat["risk_score"],
                )
                event.processed = True
                event.action_taken = (
                    "QUARANTINE" if threat["risk_score"] >= 0.95
                    else "MONITOR" if threat["risk_score"] >= 0.7
                    else "LOG"
                )
                pipeline._event_log.append(event)
            except Exception:
                pass

        return Response({
            "directory": str(target),
            "files_scanned": files_scanned,
            "threats_found": len(threats_found),
            "clean_files": len(clean_files),
            "p2p_backed_up": p2p_backed_up,
            "watcher_active": watcher_started,
            "threats": [
                {
                    "file_path": t["file_path"],
                    "risk_score": t["risk_score"],
                    "risk_level": t["risk_level"],
                    "indicators": t["indicators"],
                }
                for t in threats_found
            ],
        })


# ═══════════════════════════════════════════════════════════════
# CANARY STATUS
# ═══════════════════════════════════════════════════════════════

class CanaryStatusView(APIView):
    """GET /api/v1/threats/canaries/"""
    permission_classes = [AllowAny]

    def get(self, request):
        try:
            from .analyzer import BehavioralAnalyzer
            analyzer = BehavioralAnalyzer.get_instance()
            return Response(analyzer.get_canary_status())
        except Exception:
            return Response({"total": 0, "canaries": []})


# ═══════════════════════════════════════════════════════════════
# YARA RULES
# ═══════════════════════════════════════════════════════════════

class YaraRulesView(APIView):
    """GET/POST /api/v1/threats/yara/rules/"""
    permission_classes = [AllowAny]

    def get(self, request):
        from .yara_engine import YaraEngine
        engine = YaraEngine()
        return Response({
            "rules_loaded": engine.get_rule_count(),
            "rule_names": engine.get_rule_names(),
        })

    def post(self, request):
        from .yara_engine import YaraEngine
        rule_source = request.data.get("rule")
        rule_name = request.data.get("name", "custom_rule")
        if not rule_source:
            return Response({"error": "rule source is required"}, status=400)
        engine = YaraEngine()
        result = engine.add_custom_rule(rule_name, rule_source)
        return Response(result, status=201)


# ═══════════════════════════════════════════════════════════════
# ML MODEL STATUS
# ═══════════════════════════════════════════════════════════════

class MLModelStatusView(APIView):
    """GET /api/v1/threats/ml/status/"""
    permission_classes = [AllowAny]

    def get(self, request):
        from .ml.classifier import RansomwareClassifier
        classifier = RansomwareClassifier()
        return Response(classifier.get_model_info())

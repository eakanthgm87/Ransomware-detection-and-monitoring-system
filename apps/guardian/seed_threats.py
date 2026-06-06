"""
VaultShield — Threat Event Seeder
===================================
Injects realistic ransomware attack events into the pipeline
so the Recovery tab has threat data to display and act on.
Does NOT modify any existing pipeline code.
"""

import time
from rest_framework.decorators import api_view
from django.http import JsonResponse


@api_view(["POST"])
def seed_threats(request):
    """
    POST /api/v1/guardian/seed-threats/
    Injects realistic ransomware attack events into the event pipeline.
    The Recovery tab fetches from /api/v1/pipeline/events/ and filters
    for risk_score > 0.5, so we must set event.risk_score directly.
    """
    from apps.orchestrator.views import _get_pipeline
    from apps.orchestrator.pipeline import PipelineEvent
    import uuid

    pipeline = _get_pipeline()

    attacks = [
        {
            "file_path": "protected/patient_records.csv",
            "risk_score": 0.97,
            "risk_level": "critical",
            "yara_rules": ["RANSOMWARE_Generic", "Entropy_High"],
            "entropy": 7.89,
            "scan_type": "auto_cdp_scan",
        },
        {
            "file_path": "protected/employee_data.csv",
            "risk_score": 0.92,
            "risk_level": "high",
            "yara_rules": ["RANSOMWARE_LockBit3"],
            "entropy": 7.65,
            "scan_type": "auto_cdp_scan",
        },
        {
            "file_path": "protected/project_roadmap.md",
            "risk_score": 0.88,
            "risk_level": "high",
            "yara_rules": ["AES_Encrypt_Pattern"],
            "entropy": 7.42,
            "scan_type": "auto_cdp_scan",
        },
        {
            "file_path": "protected/quarterly_budget.xlsx.txt",
            "risk_score": 0.95,
            "risk_level": "critical",
            "yara_rules": ["RANSOMWARE_REvil", "PE_MaliciousHeader"],
            "entropy": 7.91,
            "scan_type": "auto_cdp_scan",
        },
        {
            "file_path": "protected/ssh_keys_backup.txt",
            "risk_score": 0.85,
            "risk_level": "high",
            "yara_rules": ["Entropy_High"],
            "entropy": 7.33,
            "scan_type": "behavioral_analysis",
        },
    ]

    custom = request.data.get("attacks", [])
    if custom:
        attacks = custom

    injected = []
    for ev in attacks:
        # Create the event directly with the risk score pre-set
        # so pipeline stages don't reset it to 0
        event = PipelineEvent(
            event_id=str(uuid.uuid4()),
            event_type="threat_detected",
            source="guardian",
            timestamp=time.time(),
            data=ev,
            risk_score=ev.get("risk_score", 0.9),
        )

        # Decide response action based on risk score
        if event.risk_score >= 0.95:
            event.action_taken = "FULL_QUARANTINE"
        elif event.risk_score >= 0.85:
            event.action_taken = "SOFT_BLOCK"
        else:
            event.action_taken = "MONITOR"

        event.processed = True

        # Append directly to the pipeline's event log
        # (bypassing pipeline stages that would reset risk_score to 0)
        pipeline._event_log.append(event)

        injected.append({
            "event_id": event.event_id,
            "file_path": ev["file_path"],
            "risk_score": event.risk_score,
            "action": event.action_taken,
        })

    return JsonResponse({
        "status": "seeded",
        "injected": len(injected),
        "total_pipeline_events": len(pipeline._event_log),
        "events": injected,
    })

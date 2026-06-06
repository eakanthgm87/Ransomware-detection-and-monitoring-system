"""
VaultShield — Manifest & Provenance REST API Views
====================================================
Exposes P2P store, manifest queries, and recovery provenance
via REST endpoints. Does NOT modify existing guardian views.
"""

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated, AllowAny
from django.http import JsonResponse


@api_view(["POST"])
def p2p_store_folder(request):
    """POST /api/v1/guardian/p2p/store/ — Pre-scan and store folder to P2P."""
    from .p2p_store import P2PStoreService

    folder = request.data.get("folder", "")
    recursive = request.data.get("recursive", True)

    if not folder:
        return JsonResponse({"error": "folder is required"}, status=400)

    service = P2PStoreService()
    result = service.store_folder(folder, recursive=recursive)
    return JsonResponse(result)


@api_view(["GET"])
@permission_classes([AllowAny])
def p2p_manifest(request):
    """GET /api/v1/guardian/p2p/manifest/?file=<path> — Show chunk manifest."""
    from .p2p_store import P2PStoreService

    file_path = request.query_params.get("file", "")
    if not file_path:
        # Return all manifests
        service = P2PStoreService()
        manifests = service.get_all_manifests()
        return JsonResponse({"manifests": manifests, "total": len(manifests)})

    service = P2PStoreService()
    result = service.get_manifest(file_path)
    return JsonResponse(result)


@api_view(["GET"])
@permission_classes([AllowAny])
def recovery_provenance(request):
    """GET /api/v1/guardian/p2p/provenance/?file=<path> — Recovery history."""
    from .manifest_recovery import ManifestRecoveryService

    file_path = request.query_params.get("file", "")
    if not file_path:
        return JsonResponse({"error": "file query param is required"}, status=400)

    service = ManifestRecoveryService()
    result = service.get_provenance(file_path)
    return JsonResponse(result)


@api_view(["POST"])
def p2p_recover(request):
    """POST /api/v1/guardian/p2p/recover/ — Recover files from manifest."""
    from .manifest_recovery import ManifestRecoveryService

    files = request.data.get("files", [])
    dry_run = request.data.get("dry_run", False)

    if not files:
        return JsonResponse({"error": "files list is required"}, status=400)

    service = ManifestRecoveryService()
    result = service.recover_files(files, trigger_pid=0, dry_run=dry_run)
    return JsonResponse(result)

"""Guardian REST API URL configuration."""

from django.urls import path
from . import views
from . import manifest_views
from .seed_threats import seed_threats

app_name = "guardian"

urlpatterns = [
    path("status/", views.guardian_status, name="status"),
    path("start/", views.guardian_start, name="start"),
    path("stop/", views.guardian_stop, name="stop"),
    path("metrics/", views.guardian_metrics, name="metrics"),
    path("alerts/", views.guardian_alerts, name="alerts"),
    path("simulate/", views.simulate_attack, name="simulate"),
    path("seed-threats/", seed_threats, name="seed_threats"),
    # P2P Manifest & Provenance
    path("p2p/store/", manifest_views.p2p_store_folder, name="p2p_store"),
    path("p2p/manifest/", manifest_views.p2p_manifest, name="p2p_manifest"),
    path("p2p/provenance/", manifest_views.recovery_provenance, name="p2p_provenance"),
    path("p2p/recover/", manifest_views.p2p_recover, name="p2p_recover"),
]

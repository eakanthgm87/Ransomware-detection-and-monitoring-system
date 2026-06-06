"""Django app configuration for the Guardian module."""

from django.apps import AppConfig


class GuardianConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.guardian"
    verbose_name = "VaultShield Guardian Daemon"

    def ready(self):
        """Auto-start all protection subsystems on Django boot."""
        from .autostart import auto_bootstrap
        auto_bootstrap()

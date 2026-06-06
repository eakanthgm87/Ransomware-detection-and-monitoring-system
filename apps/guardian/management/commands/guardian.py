"""Django management command to run the Guardian daemon."""

import json
from django.core.management.base import BaseCommand
from apps.guardian.daemon import GuardianDaemon, GuardianConfig


class Command(BaseCommand):
    help = "Start the VaultShield Guardian 24/7 ransomware monitoring daemon"

    def add_arguments(self, parser):
        parser.add_argument(
            "--config", type=str, default="",
            help="Path to guardian config JSON file",
        )
        parser.add_argument(
            "--paths", nargs="+", default=None,
            help="Directories to monitor (overrides config)",
        )
        parser.add_argument(
            "--dry-run", action="store_true",
            help="Monitor only — never block/kill/recover",
        )
        parser.add_argument(
            "--threshold", type=float, default=0.85,
            help="Threat confidence threshold (0-1)",
        )
        parser.add_argument(
            "--buffer", type=float, default=3.0,
            help="Predictive defense buffer duration (seconds)",
        )

    def handle(self, *args, **options):
        if options["config"]:
            config = GuardianConfig.from_file(options["config"])
        else:
            config = GuardianConfig.from_django_settings()

        if options["paths"]:
            config.monitored_paths = options["paths"]
        if options["dry_run"]:
            config.dry_run = True
        config.threat_confidence_threshold = options["threshold"]
        config.buffer_duration_seconds = options["buffer"]

        self.stdout.write(self.style.SUCCESS(
            f"Starting Guardian — paths={config.monitored_paths} "
            f"dry_run={config.dry_run} threshold={config.threat_confidence_threshold}"
        ))

        daemon = GuardianDaemon(config)
        daemon.run_forever()

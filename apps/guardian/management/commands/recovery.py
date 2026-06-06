"""
CLI: vaultshield recovery provenance <file>

Show recovery history with full peer-source provenance.
"""

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Show recovery provenance — which peer served which chunk"

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest="action")

        prov = sub.add_parser("provenance", help="Show recovery history for a file")
        prov.add_argument("file", type=str, help="File path to query")

    def handle(self, *args, **options):
        action = options.get("action")

        if action == "provenance":
            self._handle_provenance(options)
        else:
            self.stderr.write(self.style.ERROR(
                "Usage: python manage.py recovery provenance <file>"
            ))

    def _handle_provenance(self, options):
        from apps.guardian.manifest_recovery import ManifestRecoveryService

        file_path = options["file"]
        service = ManifestRecoveryService()
        result = service.get_provenance(file_path)

        if not result.get("found"):
            self.stderr.write(self.style.ERROR(
                f"No recovery history for: {file_path}"
            ))
            return

        self.stdout.write(self.style.SUCCESS(
            f"\n🔄 Recovery Provenance for: {file_path}\n"
            f"   Total recoveries: {result['total_recoveries']}\n"
        ))

        for i, rec in enumerate(result["recoveries"], 1):
            status = "✅" if rec["all_success"] else "⚠️"
            self.stdout.write(
                f"\n   {status} Recovery #{i} — {rec['recovered_at']}\n"
                f"      Trigger PID: {rec['trigger_pid']}\n"
                f"      Chunks: {rec['total_chunks']}\n"
                f"      Avg latency: {rec['avg_latency_ms']}ms\n"
            )

            for c in rec["chunks"]:
                ok = "✓" if c["success"] else "✗"
                self.stdout.write(
                    f"      {ok} Chunk[{c['index']}] {c['chunk_hash']}... "
                    f"← Peer {c['peer_id']} ({c['peer_address']}) "
                    f"[{c['latency_ms']:.1f}ms]"
                )

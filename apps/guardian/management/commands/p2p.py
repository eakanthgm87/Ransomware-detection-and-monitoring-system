"""
CLI: vaultshield p2p store <folder>
     vaultshield p2p manifest <file>

Pre-scan and store files to P2P mesh, or query the manifest.
"""

from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "P2P mesh operations: store files or query manifest"

    def add_arguments(self, parser):
        sub = parser.add_subparsers(dest="action")

        store_parser = sub.add_parser("store", help="Pre-scan folder and store to P2P")
        store_parser.add_argument("folder", type=str, help="Folder to scan")
        store_parser.add_argument("--no-recursive", action="store_true")

        manifest_parser = sub.add_parser("manifest", help="Show chunk manifest for a file")
        manifest_parser.add_argument("file", type=str, help="File path to query")

    def handle(self, *args, **options):
        action = options.get("action")

        if action == "store":
            self._handle_store(options)
        elif action == "manifest":
            self._handle_manifest(options)
        else:
            self.stderr.write(self.style.ERROR(
                "Usage: python manage.py p2p {store <folder> | manifest <file>}"
            ))

    def _handle_store(self, options):
        from apps.guardian.p2p_store import P2PStoreService

        folder = options["folder"]
        recursive = not options.get("no_recursive", False)

        self.stdout.write(self.style.WARNING(
            f"🛡️ Pre-scanning {folder} (recursive={recursive})..."
        ))

        service = P2PStoreService()
        result = service.store_folder(folder, recursive=recursive)

        if "error" in result:
            self.stderr.write(self.style.ERROR(f"Error: {result['error']}"))
            return

        self.stdout.write(self.style.SUCCESS(
            f"\n✅ P2P Store Complete:\n"
            f"   Files processed: {result['files_processed']}\n"
            f"   Chunks distributed: {result['chunks_distributed']}\n"
            f"   Errors: {result['errors']}\n"
            f"   Time: {result['elapsed_seconds']}s\n"
        ))

        # Show per-file breakdown
        for fr in result.get("files", []):
            self.stdout.write(f"\n  📄 {fr['file']} ({fr['size']} bytes, {fr['chunks_stored']} chunks)")
            for c in fr.get("chunks", []):
                self.stdout.write(
                    f"     Chunk[{c['index']}] {c['hash']}... "
                    f"→ Peer {c['peer_id']} ({c['peer_address']})"
                )

    def _handle_manifest(self, options):
        from apps.guardian.p2p_store import P2PStoreService

        file_path = options["file"]
        service = P2PStoreService()
        manifest = service.get_manifest(file_path)

        if not manifest.get("found"):
            self.stderr.write(self.style.ERROR(
                f"No manifest found for: {file_path}\n"
                f"Run 'python manage.py p2p store <folder>' first."
            ))
            return

        self.stdout.write(self.style.SUCCESS(
            f"\n📋 Manifest for: {file_path}\n"
            f"   Total chunks: {manifest['total_chunks']}\n"
        ))

        for c in manifest["chunks"]:
            self.stdout.write(
                f"   Chunk[{c['index']}] {c['chunk_hash']}... "
                f"({c['size']} bytes) → Peer {c['peer_id']} "
                f"@ {c['peer_address']} (stored {c['stored_at']})"
            )

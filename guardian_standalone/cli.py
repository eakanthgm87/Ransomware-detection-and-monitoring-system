#!/usr/bin/env python3
"""
VaultShield Guardian — CLI Interface
=======================================
Command-line interface for the Guardian daemon.

Usage:
    guardian start --paths /data /documents --p2p-port 9000
    guardian stop
    guardian status
    guardian prescan --paths /data /documents

╔══════════════════════════════════════════════════════════════╗
║  PRIMARY TRIGGER: 10 file extension changes in < 5 seconds  ║
║  by ANY single process → immediate ransomware classification ║
╚══════════════════════════════════════════════════════════════╝
"""

import json
import os
import signal
import sys
import time
from pathlib import Path

import click

# Ensure the project root is on path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


def get_rich_console():
    """Lazy import Rich console for beautiful terminal output."""
    try:
        from rich.console import Console
        return Console()
    except ImportError:
        return None


def print_banner(console=None):
    """Print the VaultShield Guardian banner."""
    banner = r"""
╔═══════════════════════════════════════════════════════════════╗
║                                                               ║
║   ██╗   ██╗ █████╗ ██╗   ██╗██╗  ████████╗                   ║
║   ██║   ██║██╔══██╗██║   ██║██║  ╚══██╔══╝                   ║
║   ██║   ██║███████║██║   ██║██║     ██║                       ║
║   ╚██╗ ██╔╝██╔══██║██║   ██║██║     ██║                       ║
║    ╚████╔╝ ██║  ██║╚██████╔╝███████╗██║                       ║
║     ╚═══╝  ╚═╝  ╚═╝ ╚═════╝ ╚══════╝╚═╝                     ║
║                                                               ║
║   ███████╗██╗  ██╗██╗███████╗██╗     ██████╗                  ║
║   ██╔════╝██║  ██║██║██╔════╝██║     ██╔══██╗                 ║
║   ███████╗███████║██║█████╗  ██║     ██║  ██║                 ║
║   ╚════██║██╔══██║██║██╔══╝  ██║     ██║  ██║                 ║
║   ███████║██║  ██║██║███████╗███████╗██████╔╝                 ║
║   ╚══════╝╚═╝  ╚═╝╚═╝╚══════╝╚══════╝╚═════╝                ║
║                                                               ║
║       G U A R D I A N   —   Ransomware Defense v1.0.0         ║
║   ─────────────────────────────────────────────────────────   ║
║   Detection: 10 ext changes in 5s = RANSOMWARE               ║
║   Kill: SIGSTOP → Forensics → SIGKILL tree → Block exe       ║
║   Recover: P2P hash-verified → Local snapshot fallback        ║
║                                                               ║
╚═══════════════════════════════════════════════════════════════╝
"""
    if console:
        console.print(banner, style="bold cyan")
    else:
        click.echo(banner)


# ═══════════════════════════════════════════════════════════════
# CLI GROUP
# ═══════════════════════════════════════════════════════════════

@click.group()
@click.version_option(version="1.0.0", prog_name="VaultShield Guardian")
def guardian():
    """VaultShield Guardian — Autonomous Ransomware Defense System."""
    pass


# ═══════════════════════════════════════════════════════════════
# START COMMAND
# ═══════════════════════════════════════════════════════════════

@guardian.command()
@click.option(
    "--paths", "-p", multiple=True,
    default=[],
    help="Directories to monitor (can specify multiple)",
)
@click.option(
    "--p2p-port", default=9000, type=int,
    help="P2P network listen port (default: 9000)",
)
@click.option(
    "--dry-run", is_flag=True, default=False,
    help="Monitor only, never kill or recover (safe testing)",
)
@click.option(
    "--log-level", type=click.Choice(["DEBUG", "INFO", "WARNING", "ERROR"]),
    default="INFO", help="Logging level",
)
def start(paths, p2p_port, dry_run, log_level):
    """
    Start the VaultShield Guardian daemon.

    Monitors specified directories for ransomware behavior.
    Automatically kills malicious processes and recovers files.

    Example:
        guardian start --paths /data /documents --p2p-port 9000
    """
    console = get_rich_console()
    print_banner(console)

    # Configure logging
    import logging
    logging.basicConfig(
        level=getattr(logging, log_level),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler("logs/guardian.log", mode="a"),
        ],
    )
    # Create log directory
    Path("logs").mkdir(exist_ok=True)

    # Resolve paths
    monitored_paths = list(paths)
    if not monitored_paths:
        # Default to current-directory-based paths
        monitored_paths = [str(Path.cwd() / "protected")]
        Path(monitored_paths[0]).mkdir(exist_ok=True)

    # Validate paths
    valid_paths = []
    for p in monitored_paths:
        path = Path(p)
        if path.is_dir():
            valid_paths.append(str(path.resolve()))
        else:
            if console:
                console.print(f"  [yellow]⚠ Creating directory: {p}[/yellow]")
            path.mkdir(parents=True, exist_ok=True)
            valid_paths.append(str(path.resolve()))

    if console:
        console.print(f"\n[bold green]Starting Guardian Daemon...[/bold green]")
        console.print(f"\n  [bold]Configuration:[/bold]")
        console.print(f"    Monitored paths:   {', '.join(valid_paths)}")
        console.print(f"    P2P port:          {p2p_port}")
        console.print(f"    Dry run:           {'Yes (safe mode)' if dry_run else 'No (ARMED)'}")
        console.print(f"    Extension trigger: 10 changes in 5 seconds")
        console.print(f"    Entropy threshold: 7.0 (Shannon)")
        console.print(f"    Log level:         {log_level}")
        console.print()
    else:
        click.echo(f"Monitoring: {', '.join(valid_paths)}")
        click.echo(f"P2P port: {p2p_port}")
        click.echo(f"Dry run: {dry_run}")

    # Create and start daemon
    from guardian_standalone.daemon import GuardianDaemon

    daemon = GuardianDaemon(
        monitored_paths=valid_paths,
        p2p_port=p2p_port,
        dry_run=dry_run,
    )

    if console:
        console.print("[bold green]✓ Guardian daemon is ACTIVE[/bold green]")
        console.print("  Press Ctrl+C to stop...\n")
    else:
        click.echo("Guardian daemon started. Press Ctrl+C to stop.")

    try:
        daemon.run_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if console:
            status = daemon.get_status()
            console.print(f"\n[yellow]Guardian stopped.[/yellow]")
            console.print(f"  Events intercepted: {status['stats']['events_intercepted']}")
            console.print(f"  Threats detected:   {status['stats']['threats_detected']}")
            console.print(f"  Processes killed:   {status['stats']['processes_killed']}")
            console.print(f"  Files recovered:    {status['stats']['files_recovered']}")
            console.print(f"  Uptime:             {status['stats']['uptime_seconds']:.0f}s")


# ═══════════════════════════════════════════════════════════════
# STOP COMMAND
# ═══════════════════════════════════════════════════════════════

@guardian.command()
def stop():
    """Stop the running VaultShield Guardian daemon."""
    console = get_rich_console()

    pid_file = Path("data/guardian.pid")
    if not pid_file.exists():
        msg = "No running Guardian daemon found (PID file missing)"
        if console:
            console.print(f"[yellow]{msg}[/yellow]")
        else:
            click.echo(msg)
        return

    try:
        pid = int(pid_file.read_text().strip())
        os.kill(pid, signal.SIGTERM)
        if console:
            console.print(f"[green]Sent SIGTERM to Guardian daemon (PID {pid})[/green]")
        else:
            click.echo(f"Sent SIGTERM to PID {pid}")

        # Wait for process to exit
        for _ in range(10):
            try:
                os.kill(pid, 0)
                time.sleep(0.5)
            except ProcessLookupError:
                break

        # Clean up PID file
        if pid_file.exists():
            pid_file.unlink()

        if console:
            console.print("[green]Guardian daemon stopped.[/green]")
    except ProcessLookupError:
        if console:
            console.print("[yellow]Guardian daemon is not running (stale PID file)[/yellow]")
        if pid_file.exists():
            pid_file.unlink()
    except Exception as e:
        if console:
            console.print(f"[red]Error stopping daemon: {e}[/red]")
        else:
            click.echo(f"Error: {e}", err=True)


# ═══════════════════════════════════════════════════════════════
# STATUS COMMAND
# ═══════════════════════════════════════════════════════════════

@guardian.command()
def status():
    """Check VaultShield Guardian daemon status."""
    console = get_rich_console()

    pid_file = Path("data/guardian.pid")
    if not pid_file.exists():
        if console:
            console.print("[yellow]Guardian daemon is NOT running[/yellow]")
        else:
            click.echo("Status: NOT running")
        return

    try:
        pid = int(pid_file.read_text().strip())
        os.kill(pid, 0)  # Check if alive

        if console:
            console.print(f"[bold green]Guardian daemon is RUNNING[/bold green]")
            console.print(f"  PID: {pid}")

            try:
                import psutil
                proc = psutil.Process(pid)
                console.print(f"  CPU:    {proc.cpu_percent():.1f}%")
                console.print(f"  Memory: {proc.memory_info().rss / 1e6:.1f} MB")
                console.print(f"  Uptime: {time.time() - proc.create_time():.0f}s")
                console.print(f"  Threads: {proc.num_threads()}")
            except ImportError:
                pass
            except Exception:
                pass
        else:
            click.echo(f"Status: RUNNING (PID {pid})")

    except ProcessLookupError:
        if console:
            console.print("[yellow]Guardian daemon is NOT running (stale PID file)[/yellow]")
        else:
            click.echo("Status: NOT running (stale PID)")
        pid_file.unlink(missing_ok=True)
    except Exception as e:
        click.echo(f"Error: {e}", err=True)


# ═══════════════════════════════════════════════════════════════
# PRESCAN COMMAND
# ═══════════════════════════════════════════════════════════════

@guardian.command()
@click.option(
    "--paths", "-p", multiple=True, required=True,
    help="Directories to pre-scan",
)
def prescan(paths):
    """
    Pre-scan directories to build the clean file hash database.
    Run this BEFORE starting the daemon on new directories.
    """
    console = get_rich_console()

    if console:
        console.print("[bold]Pre-scanning directories...[/bold]\n")

    from guardian_standalone.p2p_network import P2PNetwork

    p2p = P2PNetwork(local_mode=True)

    for dir_path in paths:
        if not Path(dir_path).is_dir():
            if console:
                console.print(f"  [red]✗ Not a directory: {dir_path}[/red]")
            continue

        result = p2p.prescan_directory(dir_path)
        if console:
            console.print(f"  [green]✓ {dir_path}[/green]")
            console.print(f"    Files stored:      {result.get('files_stored', 0)}")
            console.print(f"    Registry entries:  {result.get('registry_entries', 0)}")
            console.print(f"    Errors:            {result.get('errors', 0)}")
        else:
            click.echo(f"  {dir_path}: {result.get('files_stored', 0)} files")

    if console:
        console.print(f"\n[bold green]Pre-scan complete.[/bold green]")


# ═══════════════════════════════════════════════════════════════
# SIMULATE COMMAND (for testing)
# ═══════════════════════════════════════════════════════════════

@guardian.command()
@click.option(
    "--target-dir", "-d", required=True,
    type=click.Path(exists=True),
    help="Directory to simulate attack in",
)
@click.option(
    "--files", "-n", default=15, type=int,
    help="Number of files to rename (default: 15, triggers at 10)",
)
@click.option(
    "--extension", "-e", default=".encrypted",
    help="Extension to rename files to",
)
def simulate(target_dir, files, extension):
    """
    Simulate a ransomware attack for testing.
    Creates test files and renames them rapidly to trigger detection.

    WARNING: Only use in test directories!
    """
    console = get_rich_console()

    if console:
        console.print(f"[bold yellow]⚠ SIMULATING RANSOMWARE ATTACK[/bold yellow]")
        console.print(f"  Target: {target_dir}")
        console.print(f"  Files:  {files}")
        console.print(f"  Extension: {extension}")
        console.print()

    target = Path(target_dir)

    # Create test files
    test_files = []
    for i in range(files):
        f = target / f"test_document_{i:03d}.docx"
        f.write_text(f"This is test document {i}. Important content here.")
        test_files.append(f)

    if console:
        console.print(f"  Created {len(test_files)} test files")
        console.print(f"  Starting rapid rename attack...")

    # Rapid rename (should trigger detection at file 10)
    import time
    start = time.time()
    for f in test_files:
        new_name = f.with_suffix(extension)
        f.rename(new_name)
        time.sleep(0.05)  # 50ms between renames — 20/sec

    elapsed = time.time() - start

    if console:
        console.print(f"\n  [bold red]Attack simulation complete![/bold red]")
        console.print(f"  Renamed {files} files in {elapsed:.2f}s")
        console.print(f"  Rate: {files/elapsed:.1f} files/sec")
        console.print(f"\n  If Guardian was running, it should have detected this")
        console.print(f"  at file #{10} (threshold: 10 in 5s)")


# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    guardian()

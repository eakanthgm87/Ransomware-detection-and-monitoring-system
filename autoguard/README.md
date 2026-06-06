# VaultShield AutoGuard 🛡️

**Autonomous Ransomware Defense System**

Real-time file monitoring → P2P backup → ransomware detection → automatic kill → automatic recovery. **Zero human intervention** after the initial `guardian scan` command.

---

## Quick Start

```bash
# 1. Install dependencies
cd autoguard
pip install -r requirements.txt

# 2. Start protecting a directory (runs 24/7 as a daemon)
python main.py scan /path/to/your/directory

# 3. (Optional) Run simulation to test the full pipeline
python main.py simulate /path/to/test/dir
```

---

## Architecture

```
┌────────────────┐     ┌──────────────────┐     ┌──────────────┐
│  Watchdog      │────▶│  Ransomware      │────▶│  Kill Switch │
│  Observer      │     │  Detector        │     │  (SIGSTOP →  │
│  (inotify)     │     │  (7-10 files/1s) │     │   forensics  │
└────────────────┘     └──────────────────┘     │   → SIGKILL) │
       ▲                       │                └──────┬───────┘
       │                       │                       │
┌──────┴─────────┐     ┌──────▼──────────┐     ┌──────▼───────┐
│  Protected     │     │  ThreatEvent    │     │  Recovery    │
│  Directory     │◀────│  (affected      │     │  Engine      │
│  (/your/path)  │     │   file list)    │     │  (P2P mesh   │
└────────────────┘     └─────────────────┘     │   restore)   │
       ▲                                       └──────┬───────┘
       │                                              │
┌──────┴─────────────────────────────────────────────┐│
│  P2P Backup Store (SHA-256 content-addressed)       ││
│  Clean copies stored BEFORE any attack              │◀
└─────────────────────────────────────────────────────┘
```

---

## How It Works

### Phase 1: Preemptive Backup
When you run `guardian scan <path>`, the system immediately:
- Scans every file in the directory
- Computes SHA-256 hashes
- Stores clean copies in the P2P mesh
- Records file metadata (permissions, timestamps)

### Phase 2: Continuous Monitoring
The watchdog observer monitors all file events:
- Created, modified, moved, deleted
- Events are fed into the per-PID sliding window detector

### Phase 3: Detection
**Primary trigger**: If ANY process modifies **7–10 files within 1 second**, it's immediately classified as ransomware.

The detector:
- Tracks events per-PID in a 1-second sliding window
- Counts unique files modified
- Fires a `ThreatEvent` listing ALL affected files

### Phase 4: Kill Switch
Within milliseconds:
1. **SIGSTOP** — Freeze the process
2. **Forensic capture** — Command line, exe path, parent tree, open handles
3. **SIGKILL** — Recursive tree kill (children first)
4. **Block** — `chmod -x` the executable

### Phase 5: Automatic Recovery
The recovery engine:
1. Queries the P2P mesh for clean versions (by SHA-256)
2. Downloads clean copies in parallel (4 workers)
3. Verifies integrity (hash match)
4. Atomic file replacement (temp → rename)
5. Restores metadata (permissions, timestamps)
6. Prints a detailed recovery report

---

## CLI Commands

| Command | Description |
|---------|-------------|
| `python main.py scan <path>` | Start continuous monitoring + P2P backup |
| `python main.py status` | Show daemon status (running/stopped) |
| `python main.py stop` | Stop the daemon gracefully |
| `python main.py simulate <path>` | Run a ransomware attack simulation |
| `python main.py help` | Show help |

---

## File Structure

```
autoguard/
├── main.py                  # Entry point
├── requirements.txt         # Dependencies
├── pyproject.toml           # Packaging config
├── guardian/
│   ├── __init__.py          # Package metadata
│   ├── config.py            # Configuration dictionary
│   ├── daemon.py            # Main daemon (ties everything together)
│   ├── detector.py          # Ransomware detection engine
│   ├── kill_switch.py       # Process kill + forensics
│   ├── p2p_backup.py        # P2P content-addressed backup store
│   ├── recovery.py          # Automatic file recovery
│   └── cli.py               # CLI interface
├── data/                    # Runtime data
│   └── p2p_store/           # P2P blob storage
└── logs/                    # Log files
    ├── guardian.log          # Detailed log
    └── audit.jsonl           # Audit trail (JSON lines)
```

---

## Configuration

Edit `guardian/config.py` to customize:

```python
CONFIG = {
    "detection_window_seconds": 1.0,    # Sliding window size
    "file_count_threshold_min": 7,      # Min files to trigger
    "file_count_threshold_max": 10,     # Max for 100% confidence
    "kill_enabled": True,               # Enable kill switch
    "dry_run": False,                   # Log-only mode
    "recovery_parallel_workers": 4,     # Parallel recovery threads
    "p2p_port": 9876,                   # P2P mesh port
}
```

---

## Safety Guards

The kill switch will **NEVER**:
- Kill PID 0 or 1 (system/init)
- Kill its own process
- Kill protected processes (sshd, bash, systemd, etc.)
- Kill PIDs < 100

---

## Requirements

- Python 3.10+
- Linux (inotify support via watchdog)
- Dependencies: `watchdog`, `psutil`, `numpy`

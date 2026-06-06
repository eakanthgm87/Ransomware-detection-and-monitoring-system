#!/usr/bin/env python3
"""
VaultShield Guardian — Integration Test Suite
================================================
Tests the complete detection → kill → recovery pipeline.

Run:
    python test_guardian.py

Tests:
    1. Extension change rate detection (PRIMARY TRIGGER)
    2. High entropy write detection
    3. Ransom note detection
    4. Kill switch (dry run)
    5. P2P content-addressed storage
    6. Recovery engine (P2P + snapshot fallback)
    7. Full pipeline integration

╔══════════════════════════════════════════════════════════════╗
║  PRIMARY TRIGGER: 10 file extension changes in < 5 seconds  ║
╚══════════════════════════════════════════════════════════════╝
"""

import hashlib
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

# Ensure imports work
sys.path.insert(0, str(Path(__file__).resolve().parent))

# ═══════════════════════════════════════════════════════════════
# TEST UTILITIES
# ═══════════════════════════════════════════════════════════════

class TestResult:
    def __init__(self, name):
        self.name = name
        self.passed = False
        self.error = ""
        self.details = ""

    def __str__(self):
        status = "✓ PASS" if self.passed else "✗ FAIL"
        s = f"  {status}: {self.name}"
        if self.details:
            s += f"\n         {self.details}"
        if self.error:
            s += f"\n         ERROR: {self.error}"
        return s


def run_tests():
    """Run all Guardian integration tests."""
    print("=" * 65)
    print("  VaultShield Guardian — Integration Test Suite")
    print("=" * 65)

    results = []
    tmpdir = tempfile.mkdtemp(prefix="guardian_test_")

    try:
        results.append(test_extension_rate_detection(tmpdir))
        results.append(test_high_entropy_detection(tmpdir))
        results.append(test_ransom_note_detection(tmpdir))
        results.append(test_p2p_content_store(tmpdir))
        results.append(test_path_hash_registry(tmpdir))
        results.append(test_recovery_from_p2p(tmpdir))
        results.append(test_recovery_from_snapshot(tmpdir))
        results.append(test_kill_switch_safety())
        results.append(test_full_pipeline(tmpdir))
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    # Summary
    print("\n" + "=" * 65)
    passed = sum(1 for r in results if r.passed)
    total = len(results)
    print(f"  RESULTS: {passed}/{total} tests passed")
    print("=" * 65)

    for r in results:
        print(r)

    print()
    if passed == total:
        print("  🛡️  ALL TESTS PASSED — Guardian is ready for deployment!")
    else:
        print(f"  ⚠️  {total - passed} test(s) failed")

    return passed == total


# ═══════════════════════════════════════════════════════════════
# TEST 1: Extension Change Rate Detection (PRIMARY TRIGGER)
# ═══════════════════════════════════════════════════════════════

def test_extension_rate_detection(tmpdir):
    """Test that 10 extension changes in 5 seconds triggers detection."""
    r = TestResult("Extension change rate detection (PRIMARY)")

    try:
        from guardian_standalone.detector import RansomwareDetector, FileEvent

        detector = RansomwareDetector()
        threats = []
        detector.add_threat_callback(lambda v: threats.append(v))

        now = time.time()
        # Simulate 10 rapid extension changes from PID 12345
        for i in range(10):
            event = FileEvent(
                timestamp=now + (i * 0.1),  # 100ms apart = all within 1s
                pid=12345,
                process_name="evil_ransomware",
                file_path=f"/data/doc_{i:03d}.encrypted",
                operation="rename",
                old_extension=".docx",
                new_extension=".encrypted",
            )
            result = detector.ingest_event(event)

        # Should have triggered at the 10th event
        if len(threats) > 0:
            threat = threats[0]
            r.passed = (
                threat.trigger == "extension_rate"
                and threat.pid == 12345
                and threat.confidence >= 0.95
            )
            r.details = (
                f"Triggered at event #10, confidence={threat.confidence:.2f}, "
                f"trigger={threat.trigger}"
            )
        else:
            r.error = "No threat detected after 10 extension changes"

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 2: High Entropy Detection
# ═══════════════════════════════════════════════════════════════

def test_high_entropy_detection(tmpdir):
    """Test high entropy write detection."""
    r = TestResult("High entropy write detection")

    try:
        from guardian_standalone.detector import RansomwareDetector, FileEvent

        detector = RansomwareDetector()
        threats = []
        detector.add_threat_callback(lambda v: threats.append(v))

        now = time.time()
        # Simulate 5 high-entropy writes (>7.0)
        for i in range(5):
            # Create a file with random-looking content
            fpath = os.path.join(tmpdir, f"encrypted_{i}.bin")
            Path(fpath).write_bytes(os.urandom(4096))

            event = FileEvent(
                timestamp=now + (i * 0.1),
                pid=54321,
                process_name="crypto_process",
                file_path=fpath,
                operation="write",
                entropy=7.5 + (i * 0.1),  # All > 7.0
            )
            detector.ingest_event(event)

        if len(threats) > 0:
            r.passed = threats[0].trigger == "high_entropy"
            r.details = f"Detected {len(threats)} high-entropy threats"
        else:
            r.error = "No threat detected for high-entropy writes"

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 3: Ransom Note Detection
# ═══════════════════════════════════════════════════════════════

def test_ransom_note_detection(tmpdir):
    """Test ransom note file creation detection."""
    r = TestResult("Ransom note creation detection")

    try:
        from guardian_standalone.detector import RansomwareDetector, FileEvent

        detector = RansomwareDetector()
        threats = []
        detector.add_threat_callback(lambda v: threats.append(v))

        # Create a ransom note file
        note_path = os.path.join(tmpdir, "HOW_TO_DECRYPT.txt")
        Path(note_path).write_text(
            "Your files have been encrypted! "
            "Send 0.5 BTC to the following bitcoin wallet address "
            "to decrypt your personal files and recover them. "
            "Payment must be made within 72 hours."
        )

        event = FileEvent(
            timestamp=time.time(),
            pid=99999,
            process_name="bad_process",
            file_path=note_path,
            operation="create",
        )
        detector.ingest_event(event)

        if len(threats) > 0:
            r.passed = threats[0].trigger == "ransom_note"
            r.details = f"Detected ransom note: {os.path.basename(note_path)}"
        else:
            r.error = "Ransom note not detected"

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 4: P2P Content-Addressed Storage
# ═══════════════════════════════════════════════════════════════

def test_p2p_content_store(tmpdir):
    """Test content-addressed storage (store and retrieve by SHA-256)."""
    r = TestResult("P2P content-addressed storage")

    try:
        from guardian_standalone.p2p_network import ContentAddressedStore

        store_dir = os.path.join(tmpdir, "p2p_store")
        store = ContentAddressedStore(store_dir)

        # Store some content
        content = b"This is a clean document that should be recoverable."
        sha256 = store.store(content, "/data/important.docx")

        # Verify hash
        expected = hashlib.sha256(content).hexdigest()
        assert sha256 == expected, f"Hash mismatch: {sha256} != {expected}"

        # Retrieve
        retrieved = store.retrieve(sha256)
        assert retrieved == content, "Retrieved content doesn't match"

        # Check existence
        assert store.has(sha256), "Store doesn't report content as existing"

        r.passed = True
        r.details = f"Stored & retrieved {len(content)} bytes, hash={sha256[:16]}..."

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 5: Path → Hash Registry
# ═══════════════════════════════════════════════════════════════

def test_path_hash_registry(tmpdir):
    """Test path-to-hash mapping for recovery lookups."""
    r = TestResult("Path → hash registry")

    try:
        from guardian_standalone.p2p_network import PathHashRegistry

        reg_file = os.path.join(tmpdir, "registry.json")
        registry = PathHashRegistry(reg_file)

        # Register some paths
        registry.register("/data/doc1.docx", "abc123hash")
        registry.register("/data/doc2.xlsx", "def456hash")

        # Look up
        assert registry.get_hash("/data/doc1.docx") == "abc123hash"
        assert registry.get_hash("/data/doc2.xlsx") == "def456hash"
        assert registry.get_hash("/data/nonexistent.txt") is None

        r.passed = True
        r.details = "Registered and retrieved 2 path→hash mappings"

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 6: Recovery from P2P
# ═══════════════════════════════════════════════════════════════

def test_recovery_from_p2p(tmpdir):
    """Test file recovery from P2P content-addressed store."""
    r = TestResult("Recovery from P2P network")

    try:
        from guardian_standalone.p2p_network import P2PNetwork
        from guardian_standalone.recovery import RecoveryEngine
        from guardian_standalone.guardian_config import GUARDIAN_CONFIG

        # Override config for test
        store_dir = os.path.join(tmpdir, "p2p_test_store")
        GUARDIAN_CONFIG["P2P_LOCAL_STORE_DIR"] = store_dir
        GUARDIAN_CONFIG["LOCAL_SNAPSHOT_DIR"] = os.path.join(tmpdir, "snapshots")

        p2p = P2PNetwork(port=0, local_mode=True)
        recovery = RecoveryEngine(p2p_network=p2p, max_workers=2)

        # Create a "clean" file and store it
        clean_dir = os.path.join(tmpdir, "clean_files")
        os.makedirs(clean_dir, exist_ok=True)
        clean_file = os.path.join(clean_dir, "report.docx")
        clean_content = b"Important quarterly report with financial data."
        Path(clean_file).write_bytes(clean_content)

        # Register in P2P
        clean_hash = hashlib.sha256(clean_content).hexdigest()
        p2p.store.store(clean_content, clean_file)
        p2p.registry.register(clean_file, clean_hash)

        # Now "corrupt" the file
        Path(clean_file).write_bytes(os.urandom(1024))

        # Recover
        report = recovery.recover_from_attack(
            affected_files=[clean_file],
            trigger_pid=99999,
            trigger_reason="test",
            dry_run=False,
        )

        # Verify recovery
        recovered_content = Path(clean_file).read_bytes()
        if recovered_content == clean_content:
            r.passed = True
            r.details = (
                f"Recovered {len(clean_content)} bytes, "
                f"hash verified, source={report.targets[0].source}"
            )
        else:
            r.error = "Recovered content doesn't match original"

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 7: Recovery from Local Snapshot
# ═══════════════════════════════════════════════════════════════

def test_recovery_from_snapshot(tmpdir):
    """Test fallback recovery from local snapshots."""
    r = TestResult("Recovery from local snapshot (fallback)")

    try:
        from guardian_standalone.recovery import RecoveryEngine
        from guardian_standalone.guardian_config import GUARDIAN_CONFIG

        snapshot_dir = os.path.join(tmpdir, "snap_test")
        GUARDIAN_CONFIG["LOCAL_SNAPSHOT_DIR"] = snapshot_dir

        recovery = RecoveryEngine(p2p_network=None, max_workers=2)

        # Create a file and snapshot it
        test_file = os.path.join(tmpdir, "snapshot_test.txt")
        original_content = b"Original file content for snapshot test."
        Path(test_file).write_bytes(original_content)

        # Create snapshot
        assert recovery.create_snapshot(test_file), "Snapshot creation failed"

        # Corrupt the file
        Path(test_file).write_bytes(b"CORRUPTED DATA")

        # Recover (no P2P — should use snapshot)
        report = recovery.recover_from_attack(
            affected_files=[test_file],
            trigger_pid=11111,
            trigger_reason="test_snapshot",
            dry_run=False,
        )

        recovered = Path(test_file).read_bytes()
        if recovered == original_content:
            r.passed = True
            r.details = f"Recovered from local snapshot, {len(original_content)} bytes"
        else:
            r.error = f"Content mismatch after snapshot recovery"

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 8: Kill Switch Safety
# ═══════════════════════════════════════════════════════════════

def test_kill_switch_safety():
    """Test kill switch safety checks (won't kill system processes)."""
    r = TestResult("Kill switch safety checks")

    try:
        from guardian_standalone.kill_switch import KillSwitch

        ks = KillSwitch()

        # Should refuse PID 1 (init)
        result = ks.execute(1, reason="test", dry_run=True)
        assert not result.success or result.action == "refused", \
            "Should refuse to kill PID 1"

        # Should refuse own PID
        result = ks.execute(os.getpid(), reason="test", dry_run=True)
        assert not result.success or result.action == "refused", \
            "Should refuse to kill own PID"

        r.passed = True
        r.details = "Correctly refused to kill PID 1 and self"

    except Exception as e:
        r.error = str(e)

    return r


# ═══════════════════════════════════════════════════════════════
# TEST 9: Full Pipeline Integration
# ═══════════════════════════════════════════════════════════════

def test_full_pipeline(tmpdir):
    """Test the complete detect → kill → recover pipeline."""
    r = TestResult("Full pipeline integration")

    try:
        from guardian_standalone.detector import RansomwareDetector, FileEvent
        from guardian_standalone.kill_switch import KillSwitch
        from guardian_standalone.recovery import RecoveryEngine
        from guardian_standalone.p2p_network import P2PNetwork
        from guardian_standalone.guardian_config import GUARDIAN_CONFIG

        # Setup
        test_dir = os.path.join(tmpdir, "pipeline_test")
        os.makedirs(test_dir, exist_ok=True)
        store_dir = os.path.join(tmpdir, "pipeline_p2p")
        snap_dir = os.path.join(tmpdir, "pipeline_snaps")
        GUARDIAN_CONFIG["P2P_LOCAL_STORE_DIR"] = store_dir
        GUARDIAN_CONFIG["LOCAL_SNAPSHOT_DIR"] = snap_dir

        # Create clean files and pre-scan
        clean_files = []
        clean_contents = {}
        for i in range(3):
            fpath = os.path.join(test_dir, f"document_{i}.docx")
            content = f"Clean content for document {i}".encode()
            Path(fpath).write_bytes(content)
            clean_files.append(fpath)
            clean_contents[fpath] = content

        p2p = P2PNetwork(port=0, local_mode=True)
        recovery = RecoveryEngine(p2p_network=p2p, max_workers=2)

        # Pre-scan (store clean hashes)
        for fpath, content in clean_contents.items():
            sha256 = hashlib.sha256(content).hexdigest()
            p2p.store.store(content, fpath)
            p2p.registry.register(fpath, sha256)
            recovery.create_snapshot(fpath)

        # Simulate attack: rapid extension changes
        detector = RansomwareDetector()
        threats = []
        detector.add_threat_callback(lambda v: threats.append(v))

        now = time.time()
        for i in range(12):  # > threshold of 10
            event = FileEvent(
                timestamp=now + (i * 0.1),
                pid=77777,
                process_name="lockbit_sim",
                file_path=clean_files[i % len(clean_files)],
                operation="rename",
                old_extension=".docx",
                new_extension=".locked",
            )
            detector.ingest_event(event)

        # Verify detection
        assert len(threats) > 0, "No threat detected in pipeline"
        threat = threats[0]
        assert threat.trigger == "extension_rate", \
            f"Wrong trigger: {threat.trigger}"

        # Kill switch (dry run)
        ks = KillSwitch()
        kill_result = ks.execute(77777, reason="pipeline test", dry_run=True)

        # Corrupt the files
        for fpath in clean_files:
            Path(fpath).write_bytes(os.urandom(512))

        # Recover
        report = recovery.recover_from_attack(
            affected_files=clean_files,
            trigger_pid=threat.pid,
            trigger_reason=threat.reason,
        )

        # Verify all files recovered
        all_recovered = True
        for fpath in clean_files:
            actual = Path(fpath).read_bytes()
            expected = clean_contents[fpath]
            if actual != expected:
                all_recovered = False

        if all_recovered and len(threats) > 0 and report.recovered == len(clean_files):
            r.passed = True
            r.details = (
                f"Detected threat (trigger={threat.trigger}, "
                f"confidence={threat.confidence:.2f}), "
                f"recovered {report.recovered}/{report.total_files} files "
                f"in {report.elapsed_seconds:.2f}s"
            )
        else:
            r.error = (
                f"Pipeline incomplete: threats={len(threats)}, "
                f"recovered={report.recovered}/{report.total_files}, "
                f"all_recovered={all_recovered}"
            )

    except Exception as e:
        r.error = str(e)
        import traceback
        r.details = traceback.format_exc()

    return r


# ═══════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════

if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)

"""Pool semantics — exclusive workers (vettd-scanner-suite#23) that can be stopped.

A SkillScanner carries per-scan mutable state (ContentExtractor._temp_dirs,
StaticAnalyzer._unreferenced_scripts, VirusTotal/LLM result attributes), so a
worker is only ever handed to one caller at a time, and always comes back. A
scan that overruns must end, and must not take the pool's capacity with it.
"""

import os
import tempfile
import threading
import time
from pathlib import Path

import pytest

import stub_scanners
from scanner_pool import ScanFailed, ScannerPool, ScanTimeout, WorkerDied


@pytest.fixture
def pool():
    pool = ScannerPool(1, stub_scanners.build)
    yield pool
    pool.close()


def scan(pool, tmp_path, instruction, timeout_s=30.0):
    """Run one stub scan. Returns (SARIF, the scan's work dir)."""
    skill_dir = Path(tempfile.mkdtemp(dir=tmp_path))
    work_dir = Path(tempfile.mkdtemp(dir=tmp_path))
    (skill_dir / "SKILL.md").write_text(instruction)
    return pool.scan(skill_dir, work_dir, time.monotonic() + timeout_s), work_dir


def is_running(pid):
    """False once the process is gone or a zombie waiting for init to reap it."""
    try:
        return Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0] != "Z"
    except FileNotFoundError:
        return False


def wait_until(condition, timeout_s=10.0):
    end = time.monotonic() + timeout_s
    while not condition() and time.monotonic() < end:
        time.sleep(0.05)
    return condition()


def test_rejects_a_zero_or_negative_size():
    with pytest.raises(ValueError):
        ScannerPool(0)
    with pytest.raises(ValueError):
        ScannerPool(-1)


def test_refuses_to_start_when_the_scanner_cannot_be_built():
    with pytest.raises(WorkerDied):
        ScannerPool(1, stub_scanners.build_broken)


def test_returns_sarif_and_reuses_the_worker(pool, tmp_path):
    before = pool._workers[0]._process.pid
    sarif, _ = scan(pool, tmp_path, "ok")
    assert sarif["runs"]
    scan(pool, tmp_path, "ok")
    # A new process per scan would re-pay the ~3s import and rule compile.
    assert pool._workers[0]._process.pid == before


@pytest.mark.skipif(not Path("/proc").is_dir(), reason="reads process state from /proc")
def test_a_scan_past_its_deadline_is_killed_and_the_slot_recovers(pool, tmp_path):
    pids_file = tmp_path / "pids"
    started = time.monotonic()
    with pytest.raises(ScanTimeout):
        scan(pool, tmp_path, f"hang {pids_file}", timeout_s=3)
    assert time.monotonic() - started < 10

    # The point of the change: nothing of the scan is still using CPU.
    worker_pid, helper_pid = pids_file.read_text().split()
    assert wait_until(lambda: not is_running(worker_pid))
    assert wait_until(lambda: not is_running(helper_pid))

    # A lost slot would wedge the shim after one slow skill.
    sarif, _ = scan(pool, tmp_path, "ok")
    assert sarif["runs"]


def test_a_killed_scan_leaves_its_debris_in_the_work_dir(pool, tmp_path):
    skill_dir, work_dir = tmp_path / "skill", tmp_path / "work"
    skill_dir.mkdir()
    work_dir.mkdir()
    (skill_dir / "SKILL.md").write_text(f"hang {tmp_path / 'pids'}")
    with pytest.raises(ScanTimeout):
        pool.scan(skill_dir, work_dir, time.monotonic() + 3)
    # The caller deletes work_dir. Anywhere else, every killed scan would leak disk.
    assert list(work_dir.glob("skill_extract_*/leftover"))


def test_a_worker_that_dies_is_reported_and_replaced(pool, tmp_path):
    with pytest.raises(WorkerDied):
        scan(pool, tmp_path, "crash")
    sarif, _ = scan(pool, tmp_path, "ok")
    assert sarif["runs"]


def test_a_scanner_exception_keeps_its_type_and_the_worker(pool, tmp_path):
    before = pool._workers[0]._process.pid
    with pytest.raises(ScanFailed) as failure:
        scan(pool, tmp_path, "raise ValueError")
    assert failure.value.exception_type == "ValueError"
    assert str(failure.value) == "scan blew up"
    scan(pool, tmp_path, "ok")
    assert pool._workers[0]._process.pid == before


def test_waiting_for_a_busy_worker_counts_against_the_deadline(pool, tmp_path):
    pids_file = tmp_path / "pids"
    first_error = []

    def hold():
        try:
            scan(pool, tmp_path, f"hang {pids_file}", timeout_s=5)
        except ScanTimeout as exc:
            first_error.append(exc)

    holder = threading.Thread(target=hold)
    holder.start()
    assert wait_until(pids_file.exists)
    held_pid = pids_file.read_text().split()[0]
    with pytest.raises(ScanTimeout):
        scan(pool, tmp_path, "ok", timeout_s=0.2)
    # Giving up in the queue must not kill the scan that holds the worker.
    os.kill(int(held_pid), 0)
    holder.join(timeout=30)
    assert first_error


def test_a_worker_that_is_slow_to_start_is_not_killed_for_it(pool, tmp_path):
    with pytest.raises(WorkerDied):
        scan(pool, tmp_path, "crash")
    replacement = pool._workers[0]._process.pid
    # Killing it here would restart the start-up on every request, forever.
    with pytest.raises(ScanTimeout):
        scan(pool, tmp_path, "ok", timeout_s=0)
    assert pool._workers[0]._process.pid == replacement
    sarif, _ = scan(pool, tmp_path, "ok")
    assert sarif["runs"]

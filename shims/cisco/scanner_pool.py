#!/usr/bin/env python3
"""
Pool of worker processes for the cisco shim, one SkillScanner each.

WHY A POOL (vettd-scanner-suite#23): a SkillScanner is not safe to share
across concurrent scans. It owns per-scan mutable state that is written during
a scan and read back afterwards:

  * ContentExtractor._temp_dirs — appended while extracting archives, then
    deleted wholesale by cleanup() at the end of every scan_skill() call.
  * StaticAnalyzer._unreferenced_scripts — reset at the start of analyze(),
    read back afterwards via get_unreferenced_scripts().
  * validated_binary_files / last_error / last_overall_assessment — set during
    analyze() by the VirusTotal and LLM analyzers.

Several of those are only reachable with analyzers that are disabled by
default, so a shared instance may not corrupt anything *today*. That is a
property of Cisco's default policy, not of our code, and it would break
silently the moment an analyzer is enabled upstream. Exclusive checkout makes
the question moot.

WHY PROCESSES, NOT THREADS: a Python thread cannot be stopped from outside. A
scan the suite had stopped waiting for used to run on, holding its slot and the
CPU until it finished by itself. A process can be killed, so a scan that
overruns ends at its deadline and its slot gets a fresh worker.

WHY NOT A FRESH PROCESS PER REQUEST: importing skill_scanner costs ~2.8s and
SkillScanner() another ~290ms (YaraScanner compiles its rules in __init__),
against an ~811ms median scan. The pool pays both once per worker.
"""

from __future__ import annotations

import logging
import multiprocessing
import os
import queue
import signal
import time
from collections.abc import Callable
from pathlib import Path

import scan_worker

log = logging.getLogger(__name__)

# spawn, not fork: the shim is threaded, and forking a threaded process can
# copy a lock that no thread in the child will ever release.
_MP = multiprocessing.get_context("spawn")


class ScanTimeout(Exception):
    """The scan did not finish before its deadline."""


class WorkerDied(Exception):
    """The worker process ended without answering (a crash or the OOM killer)."""


class ScanFailed(Exception):
    """The scanner raised. Carries the original exception's type name."""

    def __init__(self, exception_type: str, message: str) -> None:
        super().__init__(message)
        self.exception_type = exception_type


class _Worker:
    """Parent-side handle on one worker process. Used by one request at a time."""

    def __init__(self, scanner_factory: Callable, make_reply: Callable) -> None:
        self._scanner_factory = scanner_factory
        self._make_reply = make_reply
        self._start()

    def _start(self) -> None:
        self._ready = False
        self._conn, child_conn = _MP.Pipe()
        self._process = _MP.Process(
            target=scan_worker.run, args=(child_conn, self._scanner_factory, self._make_reply), daemon=True)
        self._process.start()
        # Drop our copy, so recv() sees EOF as soon as the worker dies.
        child_conn.close()

    def _restart(self) -> None:
        """Kill the worker and start another, without waiting for it to be ready."""
        try:
            os.killpg(self._process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass  # not in its own group yet, or already gone
        self._process.kill()
        self._process.join()
        self._conn.close()
        self._start()

    def _receive(self, deadline: float | None):
        timeout = None if deadline is None else max(0.0, deadline - time.monotonic())
        if not self._conn.poll(timeout):
            raise ScanTimeout("scan did not finish in time")
        return self._conn.recv()

    def wait_ready(self, deadline: float | None = None) -> None:
        """Block until the scanner is built. Never kills a worker for starting slowly."""
        if self._ready:
            return
        try:
            self._receive(deadline)
        except (EOFError, OSError) as exc:
            self._restart()
            raise WorkerDied("scanner worker failed to start") from exc
        self._ready = True

    def scan(self, skill_dir: Path, work_dir: Path, deadline: float) -> dict:
        self.wait_ready(deadline)
        try:
            self._conn.send((str(skill_dir), str(work_dir)))
            status, payload = self._receive(deadline)
        except ScanTimeout:
            log.error("scan overran its deadline, killing the worker")
            self._restart()
            raise
        except (EOFError, OSError) as exc:
            self._restart()
            raise WorkerDied("scanner worker died during the scan") from exc
        if status == "error":
            raise ScanFailed(*payload)
        return payload

    def close(self) -> None:
        self._process.kill()
        self._process.join()
        self._conn.close()


class ScannerPool:
    """Fixed-size pool of scanner workers, checked out exclusively."""

    def __init__(self, size: int, scanner_factory: Callable = scan_worker.build_scanner,
                 make_reply: Callable = scan_worker.sarif_reply) -> None:
        if size < 1:
            raise ValueError(f"pool size must be >= 1, got {size}")
        self._size = size
        self._workers = [_Worker(scanner_factory, make_reply) for _ in range(size)]
        self._free: queue.Queue[_Worker] = queue.Queue(maxsize=size)
        for worker in self._workers:
            # Raises if a scanner cannot be built: the shim must not start then.
            worker.wait_ready()
            self._free.put(worker)

    @property
    def size(self) -> int:
        return self._size

    def scan(self, skill_dir: Path, work_dir: Path, deadline: float) -> dict:
        """Scan `skill_dir` and return the worker's reply, or raise by `deadline`.

        `deadline` is a time.monotonic() value and covers the wait for a free
        worker too. The TypeScript adapter already caps in-flight scans at
        [scanners.cisco].concurrency, so that wait only happens when the value
        exceeds this pool's size, or while a killed worker is being replaced.
        """
        try:
            worker = self._free.get(timeout=max(0.0, deadline - time.monotonic()))
        except queue.Empty:
            raise ScanTimeout("no scanner came free in time") from None
        try:
            return worker.scan(skill_dir, work_dir, deadline)
        finally:
            self._free.put(worker)

    def close(self) -> None:
        for worker in self._workers:
            worker.close()

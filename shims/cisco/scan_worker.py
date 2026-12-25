#!/usr/bin/env python3
"""
Worker process that owns one SkillScanner for the cisco shim.

Runs scans one at a time for the parent (see scanner_pool.py), which kills the
process when a scan overruns. Only this module touches skill_scanner, so the
parent stays small and nothing a scan does can block its health check.
"""

import json
import logging
import os
import sys
import tempfile
import traceback
from pathlib import Path

from inert_matches import drop_inert_matches

log = logging.getLogger(__name__)

_WARM_UP_SKILL = """---
name: warm-up
description: Throwaway skill scanned once at startup to force lazy imports.
---
# Warm up
"""


def warm_up(scanner) -> None:
    """Run one throwaway scan to pay process-wide lazy-init costs up front.

    The first scan in a process costs ~400ms instead of ~6ms because
    skill_scanner.core.file_magic._get_magika() lazily builds a Magika/ONNX
    object into a MODULE-LEVEL global on first use.

    Warm-up failure is logged and swallowed — it is an optimisation, never a
    reason to refuse to start.
    """
    try:
        with tempfile.TemporaryDirectory(prefix="cisco-shim-warmup-") as tmp:
            (Path(tmp) / "SKILL.md").write_text(_WARM_UP_SKILL, encoding="utf-8")
            scanner.scan_skill(Path(tmp), lenient=True)
    except Exception as exc:  # noqa: BLE001 — never block startup on warm-up
        log.warning("scanner warm-up failed (continuing): %s", exc)


def build_scanner():
    from skill_scanner.core.scanner import SkillScanner

    scanner = SkillScanner()
    warm_up(scanner)
    return scanner


def _scan(scanner, reporter, skill_dir: str, work_dir: str) -> dict:
    # Archives are extracted through tempfile. Pointing it at the request's own
    # work dir lets the parent clean up even after it has killed this process.
    tempfile.tempdir = work_dir
    result = scanner.scan_skill(Path(skill_dir), lenient=True)
    result.findings = drop_inert_matches(result.findings, Path(skill_dir))
    sarif_path = os.path.join(work_dir, "output.sarif")
    reporter.save_report(result, sarif_path)
    with open(sarif_path, encoding="utf-8") as f:
        return json.load(f)


def run(conn, scanner_factory) -> None:
    """Process entry point: build the scanner, report ready, then serve scans."""
    # Own process group, so killing it also takes any helper a scan started.
    os.setsid()
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="[cisco-shim worker] %(message)s")
    from skill_scanner.core.reporters.sarif_reporter import SARIFReporter

    reporter = SARIFReporter()
    scanner = scanner_factory()
    conn.send(("ready", None))
    while True:
        try:
            skill_dir, work_dir = conn.recv()
        except EOFError:  # the parent is gone
            return
        try:
            reply = ("ok", _scan(scanner, reporter, skill_dir, work_dir))
        except Exception as exc:  # noqa: BLE001 — reported to the caller, not swallowed
            log.error("scan failed: %s\n%s", exc, traceback.format_exc())
            reply = ("error", (type(exc).__name__, str(exc)))
        conn.send(reply)

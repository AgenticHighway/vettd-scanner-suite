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


def sarif_reply(result, work_dir: str) -> dict:
    """The rules scan's answer: Cisco's own SARIF report."""
    from skill_scanner.core.reporters.sarif_reporter import SARIFReporter

    sarif_path = os.path.join(work_dir, "output.sarif")
    SARIFReporter().save_report(result, sarif_path)
    with open(sarif_path, encoding="utf-8") as f:
        return json.load(f)


# ─── The AI judge ────────────────────────────────────────────────────────────


class AiAnalysisFailed(Exception):
    """The judge gave no valid answer. Never reported as a clean scan."""


def build_ai_scanner():
    """A SkillScanner whose only analyzer is Cisco's LLM judge.

    Judge alone, because the rules already run as their own scanner and would be
    reported twice. Model settings come from the environment (see server.py).
    """
    from skill_scanner.core.analyzers.llm_analyzer import LLMAnalyzer
    from skill_scanner.core.scan_policy import ScanPolicy
    from skill_scanner.core.scanner import SkillScanner

    policy = ScanPolicy.default()
    judge = LLMAnalyzer(
        model=os.environ["CISCO_SHIM_AI_MODEL"],
        api_key=os.environ.get("SKILL_SCANNER_LLM_API_KEY"),
        base_url=os.environ.get("SKILL_SCANNER_LLM_BASE_URL"),
        provider=os.environ.get("SKILL_SCANNER_LLM_PROVIDER"),
        policy=policy,
    )
    judge.consensus_runs = int(os.environ.get("CISCO_SHIM_AI_RUNS", "3"))
    # No warm-up scan: it would be a paid model call on every start.
    return SkillScanner(analyzers=[judge], policy=policy)


def ai_reply(result, _work_dir: str) -> dict:
    """The judge's findings with their votes, plus the tokens the scan used.

    Not SARIF: Cisco's SARIF report drops both the votes and the fact that the
    judge failed, so a failed scan would read as a clean one.
    """
    failed = next((f for f in result.findings if f.rule_id == "LLM_ANALYSIS_FAILED"), None)
    if failed:
        raise AiAnalysisFailed(failed.metadata.get("error") or failed.description)
    return {
        "findings": [
            {
                "ruleId": f.rule_id,
                "severity": f.severity.value,
                "title": f.title,
                "description": f.description,
                "filePath": f.file_path,
                "line": f.line_number,
                "votes": f.metadata.get("consensus_votes"),
                "runs": f.metadata.get("consensus_total_runs"),
            }
            for f in result.findings
        ],
        "usage": result.llm_usage,
    }


# ─── Worker loop ─────────────────────────────────────────────────────────────


def run(conn, scanner_factory, make_reply=sarif_reply) -> None:
    """Process entry point: build the scanner, report ready, then serve scans."""
    # Own process group, so killing it also takes any helper a scan started.
    os.setsid()
    logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                        format="[cisco-shim worker] %(message)s")
    scanner = scanner_factory()
    conn.send(("ready", None))
    while True:
        try:
            skill_dir, work_dir = conn.recv()
        except EOFError:  # the parent is gone
            return
        try:
            # Archives are extracted through tempfile. Pointing it at the request's own
            # work dir lets the parent clean up even after it has killed this process.
            tempfile.tempdir = work_dir
            result = scanner.scan_skill(Path(skill_dir), lenient=True)
            reply = ("ok", make_reply(result, work_dir))
        except Exception as exc:  # noqa: BLE001 — reported to the caller, not swallowed
            log.error("scan failed: %s\n%s", exc, traceback.format_exc())
            reply = ("error", (type(exc).__name__, str(exc)))
        conn.send(reply)

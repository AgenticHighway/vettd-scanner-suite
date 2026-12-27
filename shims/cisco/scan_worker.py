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


def sarif_reply(result, work_dir: str, skill_dir: str, _scanner) -> dict:
    """The rules scan's answer: Cisco's own SARIF report."""
    from skill_scanner.core.reporters.sarif_reporter import SARIFReporter

    result.findings = drop_inert_matches(result.findings, Path(skill_dir))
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
    # No warm-up scan: it would be a paid model call on every start.
    return SkillScanner(analyzers=[judge], policy=policy)


# Where Cisco also looks for a file SKILL.md names, in its order (format_referenced_files).
_REFERENCE_FOLDERS = ("rules", "references", "assets", "templates")

_NOT_IN_FULL = "LLM_CONTEXT_BUDGET_EXCEEDED"


def _names_in_prompt(path: str, paths: set[str]) -> list[str]:
    """The names Cisco may have used for one file: its path, or how SKILL.md refers to it."""
    names = [path, f"./{path}"]
    folder, _, rest = path.partition("/")
    if folder in _REFERENCE_FOLDERS and rest:
        earlier = [rest] + [f"{f}/{rest}" for f in _REFERENCE_FOLDERS[:_REFERENCE_FOLDERS.index(folder)]]
        if not paths.intersection(earlier):  # otherwise that name means one of those files
            names.append(rest)
    # Cisco calls SKILL.md's own header "MANIFEST", so that name never shows a file was read.
    return [name for name in names if name != "MANIFEST"]


def files_not_read(result, skill_dir: str, judge) -> dict:
    """The files the judge saw only in part, and the ones it never saw.

    Cisco sends the model SKILL.md, the scripts, and the files SKILL.md names, up
    to a size limit. It gives a notice for a file it left out for its size, but
    none for a document SKILL.md does not name, so a scan could look clean with a
    file unread. This compares every file with what went into the prompt.
    """
    from skill_scanner.core.analyzers.llm_prompt_builder import source_evidence_id

    root = Path(skill_dir)
    paths = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and p.stat().st_size > 0}
    notices = {(f.file_path or "").removesuffix(" (instruction body)")
               for f in result.findings if f.rule_id == _NOT_IN_FULL}
    partly_read, unread = [], []
    for path in sorted(paths):
        names = _names_in_prompt(path, paths)
        if not any(source_evidence_id(name) in judge._allowed_evidence_ids for name in names):
            unread.append(path)
        elif notices.intersection(names):
            partly_read.append(path)
    return {"partlyRead": partly_read, "unread": unread}


def ai_reply(result, _work_dir: str, skill_dir: str, scanner) -> dict:
    """The judge's findings, the files it did not read, and the tokens the scan used.

    Not SARIF: Cisco's SARIF report drops the fact that the judge failed, so a
    failed scan would read as a clean one.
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
            }
            for f in result.findings if f.rule_id != _NOT_IN_FULL  # reported as files below
        ],
        **files_not_read(result, skill_dir, scanner.analyzers[0]),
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
            reply = ("ok", make_reply(result, work_dir, skill_dir, scanner))
        except Exception as exc:  # noqa: BLE001 — reported to the caller, not swallowed
            log.error("scan failed: %s\n%s", exc, traceback.format_exc())
            reply = ("error", (type(exc).__name__, str(exc)))
        conn.send(reply)

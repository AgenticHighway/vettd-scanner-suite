"""Scanner stubs built inside worker processes.

Workers are spawned, so a stub has to be importable by name. A closure or a
class defined in a test function would not survive the trip.
"""

import os
import subprocess
import tempfile
import time
from pathlib import Path

from skill_scanner.core.analyzers.llm_prompt_builder import source_evidence_id
from skill_scanner.core.models import Finding, ScanResult, Severity, ThreatCategory


def _finding(rule_id, severity, **metadata):
    return Finding(id=rule_id, rule_id=rule_id, category=ThreatCategory.DATA_EXFILTRATION,
                   severity=severity, title=rule_id, description="stub", file_path="SKILL.md",
                   metadata=metadata)


class StubJudge:
    _allowed_evidence_ids = {source_evidence_id("SKILL.md")}


class StubScanner:
    """Follows the instruction written in the skill's SKILL.md."""

    analyzers = [StubJudge()]

    def scan_skill(self, directory, **_kwargs):
        action, _, argument = (Path(directory) / "SKILL.md").read_text().partition(" ")
        if action == "hang":
            # Leaves both kinds of debris a killed scan can: extracted files and a helper process.
            helper = subprocess.Popen(["sleep", "600"])
            Path(tempfile.mkdtemp(prefix="skill_extract_"), "leftover").write_text("x")
            Path(argument).write_text(f"{os.getpid()} {helper.pid}")
            while True:
                time.sleep(0.01)
        if action == "crash":
            os._exit(1)
        if action == "raise":
            raise {"MemoryError": MemoryError, "ValueError": ValueError}[argument]("scan blew up")
        if action == "judged":
            return ScanResult(
                skill_name="judged", skill_directory=str(directory),
                findings=[_finding("LLM_DATA_EXFILTRATION", Severity.HIGH)],
                llm_usage={"input_tokens": 100, "output_tokens": 10, "total_tokens": 110})
        if action == "judge_failed":
            return ScanResult(
                skill_name="judge_failed", skill_directory=str(directory),
                findings=[_finding("LLM_ANALYSIS_FAILED", Severity.INFO, error=argument)])
        return ScanResult(skill_name=str(os.getpid()), skill_directory=str(directory))


def build():
    return StubScanner()


def build_broken():
    raise RuntimeError("no rules on disk")

"""Scanner stubs built inside worker processes.

Workers are spawned, so a stub has to be importable by name. A closure or a
class defined in a test function would not survive the trip.
"""

import os
import subprocess
import tempfile
import time
from pathlib import Path

from skill_scanner.core.models import ScanResult


class StubScanner:
    """Follows the instruction written in the skill's SKILL.md."""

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
        return ScanResult(skill_name=str(os.getpid()), skill_directory=str(directory))


def build():
    return StubScanner()


def build_broken():
    raise RuntimeError("no rules on disk")

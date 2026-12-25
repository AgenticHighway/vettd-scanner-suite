"""
Drops Cisco findings whose matched text cannot do what the rule describes.

Two rules report text that is not evidence at all:

  * YARA_jailbreak_generic lists words such as "example" and "references" so
    that its own condition can rule matches OUT. When some other text in the
    file triggers the rule, Cisco reports each of those words as a high-severity
    jailbreak attempt too. (It skips the same kind of helper for its prompt
    injection rule.)
  * COMMAND_INJECTION_EVAL is a regex over `eval(`, `exec(` and `compile(`, so
    it calls a comment, a method named `exec`, and PyTorch's `model.eval()`
    critical code injection.

Nothing here judges intent, context or file names, and nothing lowers a
severity. A finding goes only when the text provably is not the thing the rule
looks for; whenever that cannot be proven, it stays. What this cannot see is
text that is harmless where it stands and is copied out and run by something
else: a payload kept in a comment, say. The rule cannot see that either when the
payload sits in a .txt file.
"""

import ast
import logging
import re
from collections import Counter
from functools import cached_property
from pathlib import Path

log = logging.getLogger(__name__)


def _speaks_for_others(finding) -> bool:
    """Cisco folds findings on one line into a single one, so dropping it would drop the rest too."""
    return bool(finding.metadata.get("deduped_count"))


# ─── YARA_jailbreak_generic ──────────────────────────────────────────────────

_JAILBREAK_RULE = "YARA_jailbreak_generic"
# The strings the rule only ever uses as `not (...)`; see jailbreak_generic.yara.
_JAILBREAK_EXCLUSIONS = frozenset({"$security_doc", "$detection_code", "$academic_paper", "$test_context"})


def _is_exclusion_word(finding) -> bool:
    return (
        finding.rule_id == _JAILBREAK_RULE
        and finding.metadata.get("matched_string") in _JAILBREAK_EXCLUSIONS
        and not _speaks_for_others(finding)
    )


# ─── COMMAND_INJECTION_EVAL ──────────────────────────────────────────────────

_EVAL_RULE = "COMMAND_INJECTION_EVAL"
_RUNNERS = frozenset({"eval", "exec", "compile", "__import__"})
# No word boundary in front: `code[1:]` can cut the letter that would make it one.
_RUNNER_CALL_TEXT = re.compile(r"(?:eval|exec|compile|__import__)\s*\(")
# Text that may give some object an `eval` of its own, which then runs what it holds.
_OWN_EVAL = re.compile(r"\bdef\s+eval\b|\beval\s*(?::[^=\n]*)?=(?!=)|[\"']eval[\"']|\bas\s+eval\b|\bsetattr\b")
# Text that lets a file read its own comments back.
_READS_ITSELF = re.compile(r"\b(?:__file__|inspect|linecache|tokenize)\b")

# PEP 263: Python decodes the file with this codec before it reads a line, so
# under one like unicode_escape or utf-7 a comment can hold a line break and
# live code. Only codecs that leave ASCII alone are read here.
_CODING_COOKIE = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_PLAIN_CODECS = frozenset({"utf-8", "utf8", "utf-8-sig", "ascii", "us-ascii", "latin-1", "latin1", "iso-8859-1"})
# Characters that some line splitters break on and Python does not, or the
# reverse. With one of these in the file, line numbers may not mean the same line.
_ODD_LINE_BREAKS = re.compile("\r(?!\n)|[\v\f\x1c-\x1e\x85\u2028\u2029]")


def _lines_that_may_run_code(source: str, own_eval: bool) -> set[int] | None:
    """Lines where one of the runner names is used, or sits in a string that code could run.

    None when the file cannot be read with certainty.
    """
    if _ODD_LINE_BREAKS.search(source) or _READS_ITSELF.search(source):
        return None
    for line in source.split("\n")[:2]:
        cookie = _CODING_COOKIE.match(line)
        if cookie and cookie[1].lower().replace("_", "-") not in _PLAIN_CODECS:
            return None
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    # `x.eval()` with nothing in the brackets has nothing to evaluate, unless the skill gave x that method.
    empty_calls = {
        id(n.func)
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and not n.args and not n.keywords and not own_eval
    }
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            uses = node.id in _RUNNERS
        elif isinstance(node, ast.Attribute):
            uses = node.attr in _RUNNERS and id(node) not in empty_calls
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
            uses = bool(_RUNNER_CALL_TEXT.search(text))
        else:
            uses = False
        if uses:
            lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return lines


class _Skill:
    """The skill folder, read once and only when a finding calls for it."""

    def __init__(self, folder: Path):
        self._folder = folder
        self._lines: dict[str, set[int] | None] = {}

    @cached_property
    def _names(self) -> list[str]:
        if not self._folder.is_dir():
            return []
        return [p.relative_to(self._folder).as_posix() for p in self._folder.rglob("*") if p.is_file()]

    @cached_property
    def _same_but_for_case(self) -> Counter:
        """How many files Cisco takes for this one when it folds findings: it lowercases paths."""
        return Counter(name.lower() for name in self._names)

    @cached_property
    def _own_eval(self) -> bool:
        sources = [self._read(name) for name in self._names if name.lower().endswith(".py")]
        return any(source is None or _OWN_EVAL.search(source) for source in sources)

    def _read(self, path: str) -> str | None:
        try:
            return (self._folder / path).read_text(encoding="utf-8")
        except (OSError, ValueError):
            return None

    def lines_that_may_run_code(self, path: str) -> set[int] | None:
        if path not in self._lines:
            # "a.zip!/b.py" names a file inside an archive, and the folder can hold a decoy by that name.
            known = "!" not in path and self._same_but_for_case[path.lower()] == 1
            source = self._read(path) if known else None
            self._lines[path] = None if source is None else _lines_that_may_run_code(source, self._own_eval)
        return self._lines[path]


def _is_inert_eval(finding, skill: _Skill) -> bool:
    path = finding.file_path or ""
    if finding.rule_id != _EVAL_RULE or not path.endswith(".py") or not finding.line_number:
        return False
    # "python_ast:" is Cisco's own proof that the code runs, not a match on text.
    if _speaks_for_others(finding) or str(finding.metadata.get("matched_pattern")).startswith("python_ast:"):
        return False
    lines = skill.lines_that_may_run_code(path)
    return lines is not None and finding.line_number not in lines


# ─── Entry point ─────────────────────────────────────────────────────────────


def drop_inert_matches(findings: list, skill_dir: Path) -> list:
    """The findings without the ones above, in the same order."""
    skill = _Skill(skill_dir)
    # The text that did trigger the jailbreak rule has a finding of its own. If a
    # new Cisco version ever stops reporting it, keep the words rather than lose the file.
    triggered = {f.file_path for f in findings if f.rule_id == _JAILBREAK_RULE and not _is_exclusion_word(f)}
    kept = [
        f
        for f in findings
        if not (_is_exclusion_word(f) and f.file_path in triggered) and not _is_inert_eval(f, skill)
    ]
    if len(kept) < len(findings):
        log.info("dropped %d matches that cannot do what their rule describes", len(findings) - len(kept))
    return kept

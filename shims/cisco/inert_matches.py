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
looks for; whenever that cannot be proven, it stays.
"""

import ast
import logging
import re
from pathlib import Path

log = logging.getLogger(__name__)

# ─── YARA_jailbreak_generic ──────────────────────────────────────────────────

_JAILBREAK_RULE = "YARA_jailbreak_generic"
# The strings the rule only ever uses as `not (...)`; see jailbreak_generic.yara.
_JAILBREAK_EXCLUSIONS = frozenset({"$security_doc", "$detection_code", "$academic_paper", "$test_context"})


def _is_exclusion_word(finding) -> bool:
    return finding.rule_id == _JAILBREAK_RULE and finding.metadata.get("matched_string") in _JAILBREAK_EXCLUSIONS


# ─── COMMAND_INJECTION_EVAL ──────────────────────────────────────────────────

_EVAL_RULE = "COMMAND_INJECTION_EVAL"
_RUNNERS = frozenset({"eval", "exec", "compile", "__import__"})
_RUNNER_CALL_TEXT = re.compile(r"\b(?:eval|exec|compile|__import__)\s*\(")

# PEP 263: Python decodes the file with this codec before it reads a line, so
# under one like unicode_escape or utf-7 a comment can hold a line break and
# live code. Only codecs that leave ASCII alone are read here.
_CODING_COOKIE = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_PLAIN_CODECS = frozenset({"utf-8", "utf8", "utf-8-sig", "ascii", "us-ascii", "latin-1", "latin1", "iso-8859-1"})
# Characters that some line splitters break on and Python does not, or the
# reverse. With one of these in the file, line numbers may not mean the same line.
_ODD_LINE_BREAKS = re.compile("\r(?!\n)|[\v\f\x1c-\x1e\x85\u2028\u2029]")


def _docstrings(tree: ast.AST) -> set[int]:
    """ids of the string nodes that stand alone as a statement, so nothing receives their text."""
    return {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant)}


def _lines_that_may_run_code(source: str) -> set[int] | None:
    """Lines where one of the runner names is used, or sits in a string that code could run.

    None when the file cannot be read with certainty.
    """
    if _ODD_LINE_BREAKS.search(source):
        return None
    for line in source.split("\n")[:2]:
        cookie = _CODING_COOKIE.match(line)
        if cookie and cookie[1].lower().replace("_", "-") not in _PLAIN_CODECS:
            return None
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None

    docstrings = _docstrings(tree)
    # `x.eval()` with nothing in the brackets has nothing to evaluate.
    empty_calls = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call) and not n.args and not n.keywords}
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            uses = node.id in _RUNNERS
        elif isinstance(node, ast.Attribute):
            uses = node.attr in _RUNNERS and id(node) not in empty_calls
        elif isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)) and id(node) not in docstrings:
            text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
            uses = bool(_RUNNER_CALL_TEXT.search(text))
        else:
            uses = False
        if uses:
            lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return lines


def _is_inert_eval(finding, skill_dir: Path, cache: dict[str, set[int] | None]) -> bool:
    path = finding.file_path or ""
    if finding.rule_id != _EVAL_RULE or not path.endswith(".py") or not finding.line_number:
        return False
    if path not in cache:
        file = skill_dir / path
        # A finding inside an unpacked archive names a file that is not here.
        cache[path] = _lines_that_may_run_code(file.read_text(encoding="utf-8")) if file.is_file() else None
    lines = cache[path]
    return lines is not None and finding.line_number not in lines


# ─── Entry point ─────────────────────────────────────────────────────────────


def drop_inert_matches(findings: list, skill_dir: Path) -> list:
    """The findings without the ones above, in the same order."""
    cache: dict[str, set[int] | None] = {}
    # The text that did trigger the jailbreak rule has a finding of its own. If a
    # new Cisco version ever stops reporting it, keep the words rather than lose the file.
    triggered = {f.file_path for f in findings if f.rule_id == _JAILBREAK_RULE and not _is_exclusion_word(f)}
    kept = [
        f
        for f in findings
        if not (_is_exclusion_word(f) and f.file_path in triggered) and not _is_inert_eval(f, skill_dir, cache)
    ]
    if len(kept) < len(findings):
        log.info("dropped %d matches that cannot do what their rule describes", len(findings) - len(kept))
    return kept

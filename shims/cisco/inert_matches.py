"""
Drops Cisco findings whose matched text cannot do what the rule describes.

Two rules report text that is not evidence at all:

  * YARA_jailbreak_generic lists words such as "example" and "references" so
    that its own condition can rule matches OUT. When some other text in the
    file triggers the rule, Cisco reports each of those words as a high-severity
    jailbreak attempt too. (It skips the same kind of helper for its prompt
    injection rule.)
  * COMMAND_INJECTION_EVAL is a regex over `eval(`, `exec(` and `compile(`, so
    it calls a method named `exec`, the words "never use eval()", and PyTorch's
    `model.eval()` critical code injection.

Nothing here judges intent, context or file names, and nothing lowers a
severity. A finding goes only when the text provably is not the thing the rule
looks for; whenever that cannot be proven, it stays. The rule reads text, so
neither it nor this can see code that is put together while the skill runs, or
Python kept in a file that is not named .py.
"""

import ast
import logging
import re
import unicodedata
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
_RUNNERS = ("eval", "exec", "compile", "__import__")
_CALL = re.compile(r"(eval|exec|compile|__import__)\s*\((\s*\))?")
_NAME = re.compile(r"\b(eval|exec|compile|__import__)\b(?!\s*\()")
_DEFINITION = re.compile(r"\s*(?:async\s+)?def\s+(?:eval|exec|compile|__import__)\s*\(")
# With one of these words anywhere in the skill, no match is dropped:
#   * ways to give an object a method without writing its name;
#   * ways to reach the real `exec` under another name. Cisco finds those by parsing, but shows a
#     single finding when a harmless match of the same rule stands on that line;
#   * Perl, where `eval()` with nothing in the brackets does run something: the current line of input.
_SPECIAL = re.compile(r"[sg]etattr|__dict__|\bvars\b|builtins|perl", re.IGNORECASE)
# Characters that some line splitters break on and Python does not, or the
# reverse. With one of these in the file, line numbers may not mean the same line.
_ODD_LINE_BREAKS = re.compile("\r(?!\n)|[\v\f\x1c-\x1e\x85\u2028\u2029]")

# Parsing takes time and memory, at worst about two seconds and 300 MB for this much. A larger skill
# keeps every match.
_MAX_PYTHON_BYTES = 300_000


def _definition_lines(tree: ast.AST) -> set[int]:
    """Lines that only begin a function named like a runner, such as `def exec(self, cmd):`."""
    lines = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) or node.name not in _RUNNERS:
            continue
        header = [node.args, *([node.returns] if node.returns else [])]
        runs_something = any(isinstance(n, ast.Call) for part in header for n in ast.walk(part))
        if node.body[0].lineno > node.lineno and not runs_something:
            lines.add(node.lineno)
    return lines


def _names_given_away(tree: ast.AST) -> set[str]:
    """Runner names the code does more with than call them, so some object may have its own `eval`.

    Any place a name can stand counts: a definition, an assignment, an import, a keyword, a string.
    """
    called = {id(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    prose = {id(n.value) for n in ast.walk(tree) if isinstance(n, ast.Expr)}
    found = set()
    for node in ast.walk(tree):
        if id(node) in called:
            continue
        for _, value in ast.iter_fields(node):
            for item in value if isinstance(value, list) else [value]:
                if isinstance(item, str) and item in _RUNNERS:
                    found.add(item)
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in prose:
            # "eval x" and "eval.side_effect" name a method too, for namedtuple and MagicMock.
            found.update(_NAME.findall(node.value))
    return found


class _Skill:
    """The Python files of the skill folder, read once and only when a finding calls for it."""

    def __init__(self, folder: Path):
        self._folder = folder

    @cached_property
    def _files(self) -> dict[str, tuple[list[str], ast.AST] | None]:
        """Path to lines and syntax tree, None for a file that cannot be read with certainty."""
        if not self._folder.is_dir():
            return {}
        sizes = {
            p.relative_to(self._folder).as_posix(): p.stat().st_size for p in self._folder.rglob("*") if p.is_file()
        }
        python = [name for name in sizes if name.lower().endswith(".py")]
        if sum(sizes[name] for name in python) > _MAX_PYTHON_BYTES:
            return dict.fromkeys(python)
        # Cisco lowercases paths when it folds findings together, so A.py and a.py are one file to it.
        same_but_for_case = Counter(name.lower() for name in sizes)
        return {name: self._read(name) if same_but_for_case[name.lower()] == 1 else None for name in python}

    def _read(self, name: str) -> tuple[list[str], ast.AST] | None:
        try:
            source = (self._folder / name).read_text(encoding="utf-8")
            if _ODD_LINE_BREAKS.search(source) or _SPECIAL.search(unicodedata.normalize("NFKC", source)):
                return None
            return source.split("\n"), ast.parse(source)
        except (OSError, SyntaxError, ValueError, RecursionError, MemoryError):
            return None

    @cached_property
    def _own_methods(self) -> set[str]:
        """Runner names that some object in the skill may have a method of its own for."""
        if None in self._files.values():
            return set(_RUNNERS)
        return set().union(*(_names_given_away(tree) for _, tree in self._files.values()))

    @cached_property
    def _definitions(self) -> dict[str, set[int]]:
        return {path: _definition_lines(file[1]) for path, file in self._files.items() if file}

    def has_only_inert_calls(self, path: str, line_number: int) -> bool:
        # "a.zip!/b.py" names a file inside an archive, and the folder can hold a decoy by that name.
        file = None if "!" in path else self._files.get(path)
        if not file or not 1 <= line_number <= len(file[0]):
            return False
        calls = list(_CALL.finditer(file[0][line_number - 1]))
        if line_number in self._definitions[path]:
            return len(calls) == 1 and bool(_DEFINITION.match(file[0][line_number - 1]))
        # With nothing in the brackets there is nothing to run, in code, a comment or a string.
        return bool(calls) and all(call[2] and call[1] not in self._own_methods for call in calls)


def _is_inert_eval(finding, skill: _Skill) -> bool:
    path = finding.file_path or ""
    if finding.rule_id != _EVAL_RULE or not path.endswith(".py") or not finding.line_number:
        return False
    # "python_ast:" is Cisco's own proof that the code runs, not a match on text.
    if _speaks_for_others(finding) or str(finding.metadata.get("matched_pattern")).startswith("python_ast:"):
        return False
    return skill.has_only_inert_calls(path, finding.line_number)


# ─── Entry point ─────────────────────────────────────────────────────────────


def drop_inert_matches(findings: list, skill_dir: Path) -> list:
    """The findings without the ones above, in the same order."""
    skill = _Skill(skill_dir)
    # The text that did trigger the jailbreak rule has a finding of its own. If a
    # new Cisco version ever stops reporting it, keep the words rather than lose the file.
    triggered = {f.file_path for f in findings if f.rule_id == _JAILBREAK_RULE and not _is_exclusion_word(f)}
    kept = [
        f for f in findings if not (_is_exclusion_word(f) and f.file_path in triggered) and not _is_inert_eval(f, skill)
    ]
    if len(kept) < len(findings):
        log.info("dropped %d matches that cannot do what their rule describes", len(findings) - len(kept))
    return kept

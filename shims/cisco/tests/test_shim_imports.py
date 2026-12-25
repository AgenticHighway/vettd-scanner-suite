"""Guards the shim's import surface.

The shim depends on skill_scanner.core.* — an internal, non-public API of
cisco-ai-skill-scanner. A version bump that moves those paths must fail here
loudly rather than at container start in production.
"""

import pytest

import scan_worker
import server


def test_reports_a_scanner_version():
    assert server._SCANNER_VERSION
    assert server._SCANNER_VERSION[0].isdigit()


def test_builds_a_scanner_and_a_sarif_reporter():
    # The worker imports both inside functions, so importing the module proves nothing.
    from skill_scanner.core.reporters.sarif_reporter import SARIFReporter

    assert hasattr(scan_worker.build_scanner(), "scan_skill")
    assert hasattr(SARIFReporter(), "save_report")


def test_the_ai_judge_builds_alone_and_reads_once(monkeypatch):
    # Building it calls no model. The judge must stay the only analyzer: the rules
    # run as their own scanner, so here they would be reported twice.
    monkeypatch.setenv("CISCO_SHIM_AI_MODEL", "bedrock-mantle/google.gemma-4-26b-a4b")
    analyzers = scan_worker.build_ai_scanner().analyzers
    assert [a.get_name() for a in analyzers] == ["llm_analyzer"]
    assert analyzers[0].consensus_runs == 1


def test_a_failed_judge_is_not_a_clean_scan(monkeypatch, tmp_path):
    # Against the real package: what ai_reply looks for must still be what Cisco emits.
    monkeypatch.setenv("CISCO_SHIM_AI_MODEL", "bedrock-mantle/google.gemma-4-26b-a4b")
    scanner = scan_worker.build_ai_scanner()

    async def no_answer(*_args, **_kwargs):
        raise RuntimeError("model unreachable")

    monkeypatch.setattr(scanner.analyzers[0].request_handler, "make_request", no_answer)
    (tmp_path / "SKILL.md").write_text("---\nname: demo\ndescription: Demo skill.\n---\n# Demo\n")
    result = scanner.scan_skill(tmp_path, lenient=True)
    with pytest.raises(scan_worker.AiAnalysisFailed):
        scan_worker.ai_reply(result, "", str(tmp_path), scanner)


def test_every_file_the_judge_did_not_read_is_named(monkeypatch, tmp_path):
    # Against the real package, with only the model's answer faked: Cisco itself says
    # nothing about a document SKILL.md does not name.
    monkeypatch.setenv("CISCO_SHIM_AI_MODEL", "bedrock-mantle/google.gemma-4-26b-a4b")
    scanner = scan_worker.build_ai_scanner()
    prompts = []

    async def nothing_found(messages, **_kwargs):
        prompts.append("\n".join(m["content"] for m in messages))
        return '{"findings": [], "overall_assessment": "ok", "verdict": "SAFE", "primary_threats": []}'

    monkeypatch.setattr(scanner.analyzers[0].request_handler, "make_request", nothing_found)
    links = "[a](references/named.md) [b](short.md) [c](./dot.md) [d](huge.md)"
    files = {
        "SKILL.md": f"---\nname: demo\ndescription: Demo skill.\n---\n# Demo\n\n{links}\n",
        "run.sh": "echo in-run-sh\n",
        "long.py": "\n".join(f"print({n})  # in-long-py" for n in range(3000)),
        "references/named.md": "in-named",
        "references/short.md": "in-short",
        "dot.md": "in-dot",
        "huge.md": "in-huge " * 5000,
        "unnamed.md": "in-unnamed",
        "data.json": '{"in": "data"}',
        "empty.md": "",
        "references/MANIFEST": "in-manifest",
    }
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text(text)
    reply = scan_worker.ai_reply(scanner.scan_skill(tmp_path, lenient=True), "", str(tmp_path), scanner)
    assert reply["findings"] == []
    assert reply["partlyRead"] == ["long.py"]
    assert reply["unread"] == ["data.json", "huge.md", "references/MANIFEST", "unnamed.md"]
    # And that is what really went to the model.
    [prompt] = prompts
    assert all(mark in prompt for mark in ("in-run-sh", "in-named", "in-short", "in-dot", "in-long-py"))
    assert not any(mark in prompt for mark in ("in-huge", "in-unnamed", "in-manifest", '"in": "data"'))

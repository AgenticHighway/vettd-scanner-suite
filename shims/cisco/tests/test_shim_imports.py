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


def test_the_ai_judge_builds_alone_with_its_consensus_runs(monkeypatch):
    # Building it calls no model. The judge must stay the only analyzer: the rules
    # run as their own scanner, so here they would be reported twice.
    monkeypatch.setenv("CISCO_SHIM_AI_MODEL", "bedrock-mantle/google.gemma-4-26b-a4b")
    monkeypatch.setenv("CISCO_SHIM_AI_RUNS", "3")
    analyzers = scan_worker.build_ai_scanner().analyzers
    assert [a.get_name() for a in analyzers] == ["llm_analyzer"]
    assert analyzers[0].consensus_runs == 3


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
        scan_worker.ai_reply(result, str(tmp_path))

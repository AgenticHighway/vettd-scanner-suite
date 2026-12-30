"""Guards the shim's import surface.

The shim depends on skill_scanner.core.* — an internal, non-public API of
cisco-ai-skill-scanner. A version bump that moves those paths must fail here
loudly rather than at container start in production.
"""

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

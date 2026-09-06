from __future__ import annotations

from core.remediation.rescan import compare_scans
from schemas.finding import Category, Finding, Severity
from schemas.report import ScanReport, ScanScore


def _finding(fp: str, severity: Severity = Severity.HIGH, *, file: str = "app/Foo.php", context: str = "") -> Finding:
    return Finding(
        fingerprint=fp,
        rule_id="rule",
        title="title",
        context=context,
        category=Category.SECURITY,
        severity=severity,
        file=file,
        line_start=1,
        description="desc",
        why_it_matters="why",
        suggested_fix="fix",
    )


def test_compare_scans_resolved_new_and_score_delta(tmp_path):
    baseline = ScanReport(id="scan_a", project_path=str(tmp_path), findings=[_finding("a"), _finding("b")], score=ScanScore(security=70))
    rescan = ScanReport(id="scan_b", project_path=str(tmp_path), findings=[_finding("b"), _finding("c")], score=ScanScore(security=90))
    comparison = compare_scans(baseline, rescan, "rr")
    assert comparison.resolved_fingerprints == ["a"]
    assert comparison.unchanged_fingerprints == ["b"]
    assert comparison.new_fingerprints == ["c"]
    assert comparison.score_delta["security"] == 20
    assert comparison.severity_deltas["high"] == 0


def test_compare_scans_treats_unique_symbol_move_as_unchanged(tmp_path):
    baseline = ScanReport(
        id="scan_old",
        project_path=str(tmp_path),
        findings=[_finding("old", file="app/OldController.php", context="Controller@login")],
    )
    rescan = ScanReport(
        id="scan_new",
        project_path=str(tmp_path),
        findings=[_finding("new", file="src/LoginController.php", context="Controller@login")],
    )
    comparison = compare_scans(baseline, rescan, "rr")
    assert comparison.new_fingerprints == []
    assert comparison.resolved_fingerprints == []
    assert comparison.unchanged_fingerprints == ["new"]
    assert comparison.relocated_fingerprints == {"old": "new"}

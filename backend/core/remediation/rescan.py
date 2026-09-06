"""Before/after scan comparison for remediation runs."""

from __future__ import annotations

from schemas.report import ScanReport

from core.baseline import BaselineDiff
from core.pr_gate import evaluate_pr_gate

from .models import RescanComparison

SCORE_CATEGORIES = ["security", "performance", "architecture", "quality", "accessibility"]
SEVERITIES = ["critical", "high", "medium", "low", "info"]


def compare_scans(
    baseline_report: ScanReport,
    rescan_report: ScanReport,
    run_id: str,
) -> RescanComparison:
    del run_id
    baseline_findings = list(baseline_report.findings or [])
    current_findings = list(rescan_report.findings or [])
    baseline_by_fp = {
        str(finding.fingerprint): finding
        for finding in baseline_findings
        if str(finding.fingerprint or "")
    }
    current_by_fp = {
        str(finding.fingerprint): finding
        for finding in current_findings
        if str(finding.fingerprint or "")
    }

    new_set = set(current_by_fp) - set(baseline_by_fp)
    resolved_set = set(baseline_by_fp) - set(current_by_fp)
    unchanged_set = set(current_by_fp) & set(baseline_by_fp)
    relocated: dict[str, str] = {}
    _match_unique_semantic_relocations(
        baseline_findings,
        current_findings,
        new_set,
        resolved_set,
        unchanged_set,
        relocated,
    )

    new_fingerprints = sorted(new_set)
    resolved_fingerprints = sorted(resolved_set)
    unchanged_fingerprints = sorted(unchanged_set)
    diff = BaselineDiff(
        has_baseline=True,
        baseline_profile="balanced",
        baseline_path=str(getattr(baseline_report, "baseline_path", "") or ""),
        new_fingerprints=new_fingerprints,
        resolved_fingerprints=resolved_fingerprints,
        unchanged_fingerprints=unchanged_fingerprints,
        new_counts_by_severity=_severity_counts([current_by_fp[fp] for fp in new_fingerprints]),
        resolved_counts_by_severity=_severity_counts([baseline_by_fp[fp] for fp in resolved_fingerprints]),
        unchanged_counts_by_severity=_severity_counts([current_by_fp[fp] for fp in unchanged_fingerprints]),
    )
    gate = evaluate_pr_gate(
        rescan_report,
        preset_name="balanced",
        profile="balanced",
        baseline_diff=diff,
    )
    blocking = sorted(
        str(finding.fingerprint)
        for finding in gate.blocking_findings
        if str(finding.fingerprint or "")
    )

    score_delta: dict[str, float] = {}
    for category in SCORE_CATEGORIES:
        baseline_score = float(getattr(getattr(baseline_report, "score", None), category, 0) or 0)
        rescan_score = float(getattr(getattr(rescan_report, "score", None), category, 0) or 0)
        if baseline_score or rescan_score:
            score_delta[category] = rescan_score - baseline_score

    return RescanComparison(
        baseline_scan_id=baseline_report.id,
        rescan_scan_id=rescan_report.id,
        resolved_fingerprints=resolved_fingerprints,
        unchanged_fingerprints=unchanged_fingerprints,
        new_fingerprints=new_fingerprints,
        score_delta=score_delta,
        severity_deltas=_compute_severity_deltas(baseline_report, rescan_report),
        relocated_fingerprints=relocated,
        blocking_new_fingerprints=blocking,
        gate_passed=gate.passed,
        gate_reason=gate.reason,
    )


def _match_unique_semantic_relocations(
    baseline_findings,
    current_findings,
    new_fingerprints: set[str],
    resolved_fingerprints: set[str],
    unchanged_fingerprints: set[str],
    relocated: dict[str, str],
) -> None:
    baseline_by_key: dict[str, list] = {}
    current_by_key: dict[str, list] = {}
    for finding in baseline_findings:
        fingerprint = str(finding.fingerprint or "")
        if fingerprint not in resolved_fingerprints:
            continue
        key = _semantic_key(finding)
        if key:
            baseline_by_key.setdefault(key, []).append(finding)
    for finding in current_findings:
        fingerprint = str(finding.fingerprint or "")
        if fingerprint not in new_fingerprints:
            continue
        key = _semantic_key(finding)
        if key:
            current_by_key.setdefault(key, []).append(finding)

    for key in sorted(set(baseline_by_key) & set(current_by_key)):
        previous_rows = baseline_by_key[key]
        current_rows = current_by_key[key]
        if len(previous_rows) != 1 or len(current_rows) != 1:
            continue
        previous = previous_rows[0]
        current = current_rows[0]
        if str(previous.rule_id or "") != str(current.rule_id or ""):
            continue
        old_fingerprint = str(previous.fingerprint)
        current_fingerprint = str(current.fingerprint)
        resolved_fingerprints.discard(old_fingerprint)
        new_fingerprints.discard(current_fingerprint)
        unchanged_fingerprints.add(current_fingerprint)
        relocated[old_fingerprint] = current_fingerprint


def _semantic_key(finding) -> str:
    try:
        return str(finding.semantic_key() or "")
    except Exception:
        return ""


def _severity_counts(findings) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        severity = str(
            getattr(getattr(finding, "severity", ""), "value", getattr(finding, "severity", ""))
            or "",
        ).lower()
        if severity in SEVERITIES:
            counts[severity] = counts.get(severity, 0) + 1
    return dict(sorted(counts.items()))


def _compute_severity_deltas(baseline_report: ScanReport, rescan_report: ScanReport) -> dict[str, int]:
    baseline = _severity_counts(baseline_report.findings)
    rescan = _severity_counts(rescan_report.findings)
    return {severity: rescan.get(severity, 0) - baseline.get(severity, 0) for severity in SEVERITIES}

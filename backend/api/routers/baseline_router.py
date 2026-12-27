"""Baseline comparison and snapshot management routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from api.common import BaselineCompareResponse, handle_api_error
from core.job_manager import job_manager
from schemas.report import ScanReport

baseline_router = APIRouter()


@baseline_router.post("/scan/{job_id}/baseline/reset", response_model=ScanReport)
async def reset_baseline(job_id: str):
    """Reset the baseline to the current report (clears "new issues" for this project)."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.baseline import reset_baseline_to_report

        reset_baseline_to_report(report, profile=getattr(report, "baseline_profile", None))
    except Exception as e:
        handle_api_error(e, "Failed to reset baseline")

    return report


@baseline_router.get("/scan/{job_id}/baseline", response_model=BaselineCompareResponse)
async def compare_baseline(job_id: str, profile: str | None = Query(default=None)):
    """Compare current report with persisted baseline snapshot without mutating baseline."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.baseline import compare_baseline_snapshot

        prof = profile or getattr(report, "baseline_profile", None)
        diff = compare_baseline_snapshot(report.project_path, report.findings, profile=prof)
    except Exception as e:
        handle_api_error(e, "Failed to compare baseline")

    return BaselineCompareResponse(
        profile=diff.baseline_profile,
        baseline_path=diff.baseline_path,
        has_baseline=diff.has_baseline,
        new_findings_count=len(diff.new_fingerprints),
        resolved_findings_count=len(diff.resolved_fingerprints),
        unchanged_findings_count=len(diff.unchanged_fingerprints),
        new_finding_fingerprints=list(diff.new_fingerprints),
        resolved_finding_fingerprints=list(diff.resolved_fingerprints),
        unchanged_finding_fingerprints=list(diff.unchanged_fingerprints),
        new_counts_by_severity=dict(diff.new_counts_by_severity),
        resolved_counts_by_severity=dict(diff.resolved_counts_by_severity),
        unchanged_counts_by_severity=dict(diff.unchanged_counts_by_severity),
    )


@baseline_router.post("/scan/{job_id}/baseline/save", response_model=ScanReport)
async def save_baseline(job_id: str, profile: str | None = Query(default=None)):
    """Save baseline snapshot from current report findings and clear new-issue delta."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.baseline import reset_baseline_to_report

        reset_baseline_to_report(report, profile=profile or getattr(report, "baseline_profile", None))
    except Exception as e:
        handle_api_error(e, "Failed to save baseline")

    return report

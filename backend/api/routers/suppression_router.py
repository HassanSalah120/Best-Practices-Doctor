"""Suppression rule management routes."""

from __future__ import annotations

import contextlib
from datetime import date as date_type

from fastapi import APIRouter, HTTPException

from api.common import SuppressionRequest, SuppressionResponse, handle_api_error
from core.job_manager import job_manager

suppression_router = APIRouter()


@suppression_router.get("/scan/{job_id}/suppressions")
async def list_suppressions(job_id: str):
    """List all suppressions for the project."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.suppression import SuppressionManager

        manager = SuppressionManager(report.project_path)
        suppressions = manager.list_suppressions()

        return {
            "suppressions": [SuppressionResponse(
                id=s.id,
                rule_id=s.rule_id,
                file_pattern=s.file_pattern,
                line_start=s.line_start,
                line_end=s.line_end,
                reason=s.reason,
                until=s.until.isoformat() if s.until else None,
                created_at=s.created_at.isoformat() if s.created_at else "",
                created_by=s.created_by,
            ).model_dump() for s in suppressions],
            "total": len(suppressions),
        }
    except Exception as e:
        handle_api_error(e, f"Failed to list suppressions for job '{job_id}'")


@suppression_router.post("/scan/{job_id}/suppressions", response_model=SuppressionResponse)
async def add_suppression(job_id: str, request: SuppressionRequest):
    """Add a new suppression rule."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.suppression import SuppressionManager

        manager = SuppressionManager(report.project_path)
        finding = None
        if request.fingerprint:
            finding = next(
                (f for f in report.findings if str(getattr(f, "fingerprint", "")) == request.fingerprint),
                None,
            )
            if finding is None:
                raise HTTPException(status_code=404, detail=f"Finding not found: {request.fingerprint}")

        rule_id = (request.rule_id or "").strip()
        file_pattern = (request.file_pattern or request.file or "").strip()
        line_start = request.line_start
        line_end = request.line_end
        if finding is not None:
            rule_id = rule_id or finding.rule_id
            file_pattern = file_pattern or finding.file
            line_start = line_start if line_start is not None else finding.line_start
            line_end = line_end if line_end is not None else finding.line_end
        if not rule_id:
            raise HTTPException(status_code=400, detail="Suppression requires rule_id or fingerprint")

        until = None
        if request.until:
            with contextlib.suppress(ValueError):
                until = date_type.fromisoformat(request.until)

        rule = manager.add_suppression(
            rule_id=rule_id,
            file_pattern=file_pattern,
            line_start=line_start,
            line_end=line_end,
            reason=request.reason,
            until=until,
            created_by=request.created_by,
        )
        try:
            from core.project_memory import ProjectIntelligenceManager

            ProjectIntelligenceManager().record_suppression(
                report.project_path,
                rule_id=rule_id or "*",
            )
        except Exception:
            pass

        return SuppressionResponse(
            id=rule.id,
            rule_id=rule.rule_id,
            file_pattern=rule.file_pattern,
            line_start=rule.line_start,
            line_end=rule.line_end,
            reason=rule.reason,
            until=rule.until.isoformat() if rule.until else None,
            created_at=rule.created_at.isoformat() if rule.created_at else "",
            created_by=rule.created_by,
        )
    except Exception as e:
        handle_api_error(e, f"Failed to add suppression for job '{job_id}'")


@suppression_router.delete("/scan/{job_id}/suppressions/{suppression_id}")
async def remove_suppression(job_id: str, suppression_id: str):
    """Remove a suppression rule."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.suppression import SuppressionManager

        manager = SuppressionManager(report.project_path)
        removed = manager.remove_suppression(suppression_id)

        if not removed:
            raise HTTPException(status_code=404, detail=f"Suppression not found: {suppression_id}")

        return {"status": "removed", "id": suppression_id}
    except Exception as e:
        handle_api_error(e, f"Failed to remove suppression '{suppression_id}'")


@suppression_router.post("/scan/{job_id}/suppressions/clear-expired")
async def clear_expired_suppressions(job_id: str):
    """Clear all expired suppression rules."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.suppression import SuppressionManager

        manager = SuppressionManager(report.project_path)
        removed_count = manager.clear_expired()

        return {"status": "cleared", "removed_count": removed_count}
    except Exception as e:
        handle_api_error(e, f"Failed to clear expired suppressions for job '{job_id}'")

"""Historical scan results and trend analytics routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from api.common import handle_api_error
from core.job_manager import job_manager

history_router = APIRouter()


@history_router.get("/history/projects")
async def list_project_history():
    """List all projects with scan history."""
    try:
        from core.scan_history import ScanHistoryManager

        manager = ScanHistoryManager()
        projects = manager.list_projects()

        return {"projects": projects, "total": len(projects)}
    except Exception as e:
        handle_api_error(e, "Failed to list projects")


@history_router.get("/scan/{job_id}/history")
async def get_scan_history(job_id: str, limit: int = Query(10, ge=1, le=50)):
    """Get scan history for the project associated with a job."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.scan_history import ScanHistoryManager

        manager = ScanHistoryManager()
        history = manager.get_history_by_path(report.project_path)

        return {
            "project_path": report.project_path,
            "project_hash": history.project_hash,
            "scans": [s.to_dict() for s in history.scans[-limit:]],
            "total_scans": len(history.scans),
        }
    except Exception as e:
        handle_api_error(e, f"Failed to get history for job '{job_id}'")


@history_router.get("/scan/{job_id}/trends")
async def get_scan_trends(job_id: str, limit: int = Query(10, ge=2, le=50)):
    """Get trend analysis for the project."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.scan_history import ScanHistoryManager

        manager = ScanHistoryManager()
        history = manager.get_history_by_path(report.project_path)
        return manager.get_trend(history.project_hash, limit=limit)

    except Exception as e:
        handle_api_error(e, f"Failed to get trends for job '{job_id}'")


@history_router.get("/scan/{job_id}/trends/category/{category}")
async def get_category_trend(job_id: str, category: str, limit: int = Query(10, ge=2, le=50)):
    """Get trend for a specific category."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.scan_history import ScanHistoryManager

        manager = ScanHistoryManager()
        history = manager.get_history_by_path(report.project_path)
        return manager.get_category_trend(history.project_hash, category, limit=limit)

    except Exception as e:
        handle_api_error(e, f"Failed to get category trend for '{category}' on job '{job_id}'")


@history_router.post("/scan/{job_id}/history/save")
async def save_scan_to_history(job_id: str):
    """Save current scan to history for trend tracking."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.scan_history import ScanHistoryManager

        manager = ScanHistoryManager()
        summary = manager.add_scan(report, profile=report.baseline_profile or "balanced")

        return {
            "status": "saved",
            "job_id": job_id,
            "overall_score": summary.overall_score,
            "grade": summary.grade,
            "total_findings": summary.total_findings,
        }
    except Exception as e:
        handle_api_error(e, f"Failed to save scan to history for job '{job_id}'")


@history_router.delete("/scan/{job_id}/history")
async def clear_scan_history(job_id: str):
    """Clear scan history for the project."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.scan_history import ScanHistoryManager

        manager = ScanHistoryManager()
        history = manager.get_history_by_path(report.project_path)
        cleared = manager.clear_history(history.project_hash)

        return {"status": "cleared" if cleared else "not_found"}
    except Exception as e:
        handle_api_error(e, f"Failed to clear history for job '{job_id}'")

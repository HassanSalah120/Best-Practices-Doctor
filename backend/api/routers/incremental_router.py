"""Incremental scanning and AST cache management routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from api.common import handle_api_error
from core.job_manager import job_manager

incremental_router = APIRouter()


# --- Incremental Scanning ---

@incremental_router.get("/scan/{job_id}/incremental/status")
async def get_incremental_status(job_id: str):
    """Get incremental scan status and manifest stats."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.incremental import IncrementalScanManager

        manager = IncrementalScanManager(report.project_path)
        return manager.get_stats()

    except Exception as e:
        handle_api_error(e, f"Failed to get incremental status for job '{job_id}'")


@incremental_router.get("/scan/{job_id}/incremental/changes")
async def detect_file_changes(job_id: str, files: str = Query("", description="Comma-separated file list")):
    """Detect file changes since last scan."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.incremental import IncrementalScanManager

        manager = IncrementalScanManager(report.project_path)

        # Parse file list
        file_list = [f.strip() for f in files.split(",") if f.strip()] if files else []

        # If no files provided, get from facts
        if not file_list and hasattr(report, "facts") and report.facts:
            file_list = getattr(report.facts, "files", [])

        changes = manager.detect_changes(file_list)

        return {
            "project_path": report.project_path,
            "files_considered": len(file_list),
            "changes": changes,
            "total_changed": len(changes["added"]) + len(changes["modified"]) + len(changes["deleted"]),
            "total_unchanged": len(changes["unchanged"]),
            "detection_stats": dict(manager.last_detection_stats),
        }
    except Exception as e:
        handle_api_error(e, f"Failed to detect changes for job '{job_id}'")


@incremental_router.post("/scan/{job_id}/incremental/update")
async def update_incremental_manifest(job_id: str, files: str = Query("", description="Comma-separated file list")):
    """Update manifest with scanned files."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.incremental import IncrementalScanManager

        manager = IncrementalScanManager(report.project_path)

        # Parse file list
        file_list = [f.strip() for f in files.split(",") if f.strip()] if files else []

        # If no files provided, get from report
        if not file_list:
            file_list = [f.file for f in report.findings if f.file]
            if hasattr(report, "facts") and report.facts:
                file_list = list(set(file_list + list(getattr(report.facts, "files", []))))

        manager.update_manifest(file_list)
        stats = manager.get_stats()

        return {
            "status": "updated",
            "files_updated": len(file_list),
            "manifest": stats,
        }
    except Exception as e:
        handle_api_error(e, f"Failed to update manifest for job '{job_id}'")


@incremental_router.delete("/scan/{job_id}/incremental/manifest")
async def clear_incremental_manifest(job_id: str):
    """Clear the incremental scan manifest (force full rescan)."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.incremental import IncrementalScanManager

        manager = IncrementalScanManager(report.project_path)
        manager.clear_manifest()

        return {"status": "cleared"}
    except Exception as e:
        handle_api_error(e, f"Failed to clear manifest for job '{job_id}'")


# --- AST Cache ---

@incremental_router.get("/scan/{job_id}/ast-cache/stats")
async def get_ast_cache_stats(job_id: str):
    """Get AST cache statistics."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.ast_cache import ASTCacheManager

        with ASTCacheManager(report.project_path) as cache:
            return cache.get_stats()

    except Exception as e:
        handle_api_error(e, f"Failed to get AST cache stats for job '{job_id}'")


@incremental_router.delete("/scan/{job_id}/ast-cache")
async def clear_ast_cache(job_id: str):
    """Clear the AST cache."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.ast_cache import ASTCacheManager

        cache = ASTCacheManager(report.project_path)
        count = cache.clear_cache()

        return {"status": "cleared", "files_removed": count}
    except Exception as e:
        handle_api_error(e, f"Failed to clear AST cache for job '{job_id}'")


@incremental_router.post("/scan/{job_id}/ast-cache/invalidate")
async def invalidate_ast_cache_file(job_id: str, file_path: str = Query(..., description="File path to invalidate")):
    """Invalidate AST cache for a specific file."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.ast_cache import ASTCacheManager

        cache = ASTCacheManager(report.project_path)
        invalidated = cache.invalidate(file_path)
        cache.save()

        return {"status": "invalidated" if invalidated else "not_found", "file": file_path}
    except Exception as e:
        handle_api_error(e, f"Failed to invalidate cache for file '{file_path}' on job '{job_id}'")

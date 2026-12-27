"""Auto-fix suggestions, preview, application, and history routes."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, HTTPException, Query

from api.common import FixSuggestionResponse, _resolve_project_file, handle_api_error
from config import settings
from core.job_manager import job_manager

fix_router = APIRouter()


@fix_router.get("/scan/{job_id}/fixes")
async def get_fix_suggestions(job_id: str):
    """Get auto-fix suggestions for all findings."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.auto_fix import AutoFixEngine

        project_context = {}
        if isinstance(getattr(report, "analysis_debug", None), dict):
            project_context = dict(report.analysis_debug.get("project_context") or {})
        engine = AutoFixEngine(project_context=project_context)
        fixes_by_file = engine.get_fixes_for_findings(report.findings, report.project_path)

        result = {}
        for file_path, fixes in fixes_by_file.items():
            result[file_path] = [FixSuggestionResponse(**f.to_dict()).model_dump() for f in fixes]

        return {
            "fixes": result,
            "total_files": len(result),
            "total_fixes": sum(len(f) for f in fixes_by_file.values()),
        }
    except Exception as e:
        handle_api_error(e, f"Failed to get fix suggestions for job '{job_id}'")


@fix_router.get("/scan/{job_id}/fixes/history")
async def list_fix_history(job_id: str):
    """List applied Auto-Fix history entries for this scan."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.fix_history import FixHistoryManager

        entries = FixHistoryManager(report.project_path).list_entries(job_id=job_id)
        return {
            "entries": [entry.to_dict(include_content=False) for entry in entries],
            "total": len(entries),
        }
    except Exception as e:
        handle_api_error(e, f"Failed to list fix history for job '{job_id}'")


@fix_router.post("/scan/{job_id}/fixes/history/{entry_id}/undo")
async def undo_fix(job_id: str, entry_id: str):
    """Undo a previously applied Auto-Fix entry if the file still matches."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.fix_history import FixHistoryConflictError, FixHistoryManager

        manager = FixHistoryManager(report.project_path)
        entry = manager.get_entry(entry_id)
        if entry.job_id != job_id:
            raise HTTPException(status_code=404, detail=f"Fix history entry not found: {entry_id}")
        entry = manager.undo(entry_id)
        return {
            "status": "undone",
            "entry": entry.to_dict(include_content=False),
        }
    except FixHistoryConflictError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception as e:
        handle_api_error(e, f"Failed to undo fix '{entry_id}' on job '{job_id}'")


@fix_router.post("/scan/{job_id}/fixes/history/{entry_id}/redo")
async def redo_fix(job_id: str, entry_id: str):
    """Redo a previously undone Auto-Fix entry if the file still matches."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.fix_history import FixHistoryConflictError, FixHistoryManager

        manager = FixHistoryManager(report.project_path)
        entry = manager.get_entry(entry_id)
        if entry.job_id != job_id:
            raise HTTPException(status_code=404, detail=f"Fix history entry not found: {entry_id}")
        entry = manager.redo(entry_id)
        return {
            "status": "redone",
            "entry": entry.to_dict(include_content=False),
        }
    except FixHistoryConflictError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception as e:
        handle_api_error(e, f"Failed to redo fix '{entry_id}' on job '{job_id}'")


@fix_router.get("/scan/{job_id}/fixes/{file_path:path}")
async def get_file_fix_suggestions(job_id: str, file_path: str):
    """Get auto-fix suggestions for a specific file."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.auto_fix import AutoFixEngine

        # Get findings for this file
        file_findings = [f for f in report.findings if f.file == file_path]
        if not file_findings:
            return {"fixes": [], "total": 0}

        project_context = {}
        if isinstance(getattr(report, "analysis_debug", None), dict):
            project_context = dict(report.analysis_debug.get("project_context") or {})
        engine = AutoFixEngine(project_context=project_context)
        file_content_path = _resolve_project_file(report.project_path, file_path)

        if not file_content_path.exists():
            raise HTTPException(status_code=404, detail=f"File not found: {file_path}")

        max_bytes = max(1, int(settings.max_file_size_kb or 500)) * 1024
        if file_content_path.stat().st_size > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File is larger than the auto-fix preview limit ({settings.max_file_size_kb} KB)",
            )
        content = await asyncio.to_thread(file_content_path.read_text, encoding="utf-8", errors="replace")

        fixes = []
        for finding in file_findings:
            fix = engine.get_fix_suggestion(finding, content)
            if fix:
                fixes.append(FixSuggestionResponse(**fix.to_dict()).model_dump())

        return {
            "file": file_path,
            "fixes": fixes,
            "total": len(fixes),
        }
    except Exception as e:
        handle_api_error(e, f"Failed to get fix suggestions for file '{file_path}'")


@fix_router.post("/scan/{job_id}/fixes/{file_path:path}/apply")
async def apply_fix(
    job_id: str,
    file_path: str,
    line_start: int | None = Query(None),
    fingerprint: str | None = Query(None),
    dry_run: bool = Query(True),
):
    """Apply a fix to a file (dry_run=True by default for safety)."""
    if not dry_run and not fingerprint:
        raise HTTPException(
            status_code=422,
            detail="fingerprint is required for mutating fix applications; line-only targeting is not permitted",
        )

    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.auto_fix import AutoFixEngine

        project_context = {}
        if isinstance(getattr(report, "analysis_debug", None), dict):
            project_context = dict(report.analysis_debug.get("project_context") or {})
        engine = AutoFixEngine(project_context=project_context)
        full_path = _resolve_project_file(report.project_path, file_path)

        if not full_path.exists():
            raise HTTPException(status_code=404, detail=f"File not found: {file_path}")

        max_bytes = max(1, int(settings.max_file_size_kb or 500)) * 1024
        if full_path.stat().st_size > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File is larger than the auto-fix preview limit ({settings.max_file_size_kb} KB)",
            )
        content = await asyncio.to_thread(full_path.read_text, encoding="utf-8", errors="replace")

        # Resolve finding by exact fingerprint or disambiguated line_start
        if fingerprint:
            finding = next(
                (f for f in report.findings if str(getattr(f, "fingerprint", "")) == str(fingerprint)),
                None,
            )
            if not finding:
                raise HTTPException(status_code=404, detail=f"No finding with fingerprint {fingerprint}")
        else:
            if line_start is None:
                raise HTTPException(status_code=422, detail="Either fingerprint or line_start is required")
            matching_findings = [
                f for f in report.findings if f.file == file_path and f.line_start == line_start
            ]
            if len(matching_findings) == 0:
                raise HTTPException(status_code=404, detail=f"No finding at line {line_start}")
            if len(matching_findings) > 1:
                raise HTTPException(
                    status_code=409,
                    detail=f"Multiple findings match line {line_start} in {file_path}; exact fingerprint is required to disambiguate",
                )
            finding = matching_findings[0]

        fix = engine.get_fix_suggestion(finding, content)
        if not fix:
            raise HTTPException(status_code=400, detail="No fix available for this finding")

        if (not fix.auto_applicable or fix.strategy != "safe") and not dry_run:
            raise HTTPException(
                status_code=400,
                detail="Only safe auto-applicable fixes can be applied automatically; use dry_run preview for risky/refactor fixes",
            )

        before_content = content
        success, result = engine.apply_fix(full_path, fix, dry_run=dry_run)

        if not success:
            raise HTTPException(status_code=500, detail=f"Failed to apply fix: {result}")
        history_entry = None
        if not dry_run:
            from core.fix_history import FixHistoryManager

            history_entry = FixHistoryManager(report.project_path).record_apply(
                job_id=job_id,
                file=file_path,
                line_start=line_start,
                rule_id=finding.rule_id,
                title=fix.title,
                before_content=before_content,
                after_content=str(result),
            )

        return {
            "status": "applied" if not dry_run else "preview",
            "file": file_path,
            "line_start": line_start,
            "original_code": fix.original_code,
            "fixed_code": fix.fixed_code,
            "diff": fix.to_diff(),
            "new_content": result if dry_run else None,
            "history_entry": history_entry.to_dict(include_content=False) if history_entry else None,
        }
    except Exception as e:
        handle_api_error(e, f"Failed to apply fix to file '{file_path}'")

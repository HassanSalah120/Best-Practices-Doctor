"""Agent rules management and export routes."""

from __future__ import annotations

import io
import zipfile

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response

from api.common import handle_api_error
from core.job_manager import job_manager

agent_rules_router = APIRouter()


@agent_rules_router.get("/scan/{job_id}/agent-rules")
async def get_scan_agent_rules(
    job_id: str,
    include_catalog: bool = Query(default=False, description="Whether to include optional RULE_CATALOG.md"),
):
    """Preview generated AI-agent project rule files for a completed scan."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.agent_rules import AgentRulesGenerator

        return AgentRulesGenerator().preview(report, include_catalog=include_catalog)
    except Exception as e:
        handle_api_error(e, f"Failed to build agent rules preview for job '{job_id}'")


@agent_rules_router.get("/scan/{job_id}/agent-rules/download.zip")
async def download_scan_agent_rules_zip(
    job_id: str,
    include_catalog: bool = Query(default=False, description="Whether to include optional RULE_CATALOG.md"),
):
    """Download generated AI-agent project rule files as a path-preserving ZIP archive."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.agent_rules import AgentRulesGenerator

        preview = AgentRulesGenerator().preview(report, include_catalog=include_catalog)
        blocked = [
            str(file_info.get("path") or "")
            for file_info in preview.get("files", [])
            if file_info.get("status") == "blocked"
        ]
        if blocked:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Agent rules ZIP was not created because existing files could not be merged safely: "
                    + ", ".join(blocked)
                ),
            )
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, mode="w", compression=zipfile.ZIP_DEFLATED) as zip_file:
            for file_info in preview.get("files", []):
                archive_path = str(file_info.get("path") or "").replace("\\", "/").lstrip("/")
                parts = archive_path.split("/")
                if not archive_path or any(part in {"", ".", ".."} for part in parts):
                    raise ValueError(f"Unsafe agent rules archive path: {archive_path}")
                zip_file.writestr(archive_path, str(file_info.get("content") or ""))

        safe_job_id = "".join(ch if ch.isalnum() or ch in {"-", "_"} else "-" for ch in str(report.id or job_id))
        archive.seek(0)
        return Response(
            content=archive.getvalue(),
            media_type="application/zip",
            headers={
                "Content-Disposition": f'attachment; filename="bpd-agent-rules-pack-{safe_job_id}.zip"',
            },
        )
    except Exception as e:
        handle_api_error(e, f"Failed to build agent rules ZIP for job '{job_id}'")


@agent_rules_router.post("/scan/{job_id}/agent-rules/write")
async def write_scan_agent_rules(
    job_id: str,
    dry_run: bool = Query(default=False, description="Preview create/update/skip actions without writing files"),
    include_catalog: bool = Query(default=False, description="Whether to include optional RULE_CATALOG.md"),
    include_adapters: bool = Query(
        default=False,
        description="Whether to write third-party adapters (opt-in; default writes canonical .bpdoctor/agent/ only)",
    ),
    adapters: list[str] | None = Query(
        default=None,
        description="Optional list of specific adapters to include (e.g. cursor, windsurf, claude, root)",
    ),
):
    """Write or regenerate AI-agent project rule files for a completed scan."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.agent_rules import AgentRulesGenerator

        result = AgentRulesGenerator().write(
            report,
            dry_run=dry_run,
            include_catalog=include_catalog,
            adapters=adapters,
            include_adapters=include_adapters,
        )
        if dry_run:
            return result
        if isinstance(report.analysis_debug, dict):
            report.analysis_debug["agent_rules"] = {
                "write_status": result.get("write_status", "unknown"),
                "manifest_hash": result.get("manifest_hash", ""),
                "written": list(result.get("written") or []),
                "skipped_count": len(result.get("skipped") or []),
                "failed": list(result.get("failed") or []),
                "warnings": list(result.get("warnings") or []),
            }
        return result
    except Exception as e:
        handle_api_error(e, f"Failed to write agent rules for job '{job_id}'")


@agent_rules_router.post("/scan/{job_id}/agent-rules/cleanup")
async def cleanup_scan_agent_rules(
    job_id: str,
    dry_run: bool = Query(default=True, description="Preview cleanup actions without modifying files"),
):
    """Audit and clean up legacy BPD-owned files and managed sections (W2.8, W2.9)."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.agent_rules import AgentRulesGenerator

        return AgentRulesGenerator().cleanup(report, dry_run=dry_run)
    except Exception as e:
        handle_api_error(e, f"Failed to cleanup agent rules for job '{job_id}'")


@agent_rules_router.post("/scan/{job_id}/agent-rules/accept-baseline")
async def accept_scan_agent_rules_baseline(job_id: str):
    """Explicitly accept this reviewed scan as the Codex guard baseline."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")
    try:
        from core.baseline import save_accepted_baseline

        profile = (
            str(getattr(report, "baseline_profile", "") or "").strip()
            or str(
                (report.analysis_debug.get("scan_contract") or {}).get("profile", "")
                if isinstance(report.analysis_debug, dict)
                else ""
            ).strip()
            or "balanced"
        )
        snapshot = save_accepted_baseline(
            report.project_path,
            list(report.findings),
            profile=profile,
        )
        return {
            "accepted": True,
            "scan_id": report.id,
            "profile": snapshot.profile,
            "finding_count": snapshot.finding_count,
            "path": snapshot.path,
            "report_hash": snapshot.report_hash,
        }
    except Exception as e:
        handle_api_error(e, f"Failed to accept agent guard baseline for job '{job_id}'")

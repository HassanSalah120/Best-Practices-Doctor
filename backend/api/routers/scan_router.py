"""Scan and core project routes."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response, StreamingResponse

from api.common import (
    ContextSuggestRequest,
    FindingFeedbackRequest,
    FindingStatusUpdateRequest,
    FixSuggestionResponse,
    ProjectChangesRequest,
    ScanRequest,
    ScanResponse,
    _collect_project_files,
    _latest_completed_report,
    _load_project_map_artifact_for_report,
    _pin_overrides_from_context_payload,
    _resolve_project_file,
    _suggest_overrides_from_context_payload,
    handle_api_error,
    run_scan,
)
from config import settings
from core.detector import ProjectDetector
from core.hashing import fast_hash_hex
from core.job_manager import job_manager
from core.ruleset import Ruleset
from core.sarif import findings_to_sarif
from schemas.report import RuntimeContractSummary

scan_router = APIRouter()


# --- Health Check ---

@scan_router.get("/health")
async def health_check():
    """Health check endpoint for Tauri/Frontend."""
    return {"status": "ok", "version": "1.0.0"}


# --- Context & Preflight ---

@scan_router.post("/context/suggest")
async def suggest_project_context(request: ContextSuggestRequest):
    """
    Build a lightweight pre-scan context suggestion from project structure.

    This powers the setup UI so users can accept/edit detected context before a full scan.
    """
    from analysis.facts_builder import FactsBuilder

    path = Path(request.path)
    if not path.exists():
        raise HTTPException(status_code=400, detail=f"Path does not exist: {request.path}")
    if not path.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {request.path}")

    detector = ProjectDetector(str(path))
    project_info = await asyncio.to_thread(detector.detect)

    ruleset = Ruleset.load_default(override_path=request.ruleset_path)
    builder = FactsBuilder(
        project_info=project_info,
        ignore_patterns=ruleset.scan.ignore,
        max_file_size_kb=ruleset.scan.max_file_size_kb,
        max_files=ruleset.scan.max_files,
        context_overrides=None,
    )
    facts = await asyncio.to_thread(builder.build)

    project_context = getattr(facts, "project_context", None)
    context_payload = project_context.model_dump() if project_context is not None else {}
    suggested_overrides = _suggest_overrides_from_context_payload(context_payload)
    pinned_overrides = _pin_overrides_from_context_payload(context_payload)

    return {
        "framework": str(context_payload.get("backend_framework", "unknown") or "unknown"),
        "project_context": context_payload,
        "suggested_context": suggested_overrides,
        "pinned_context": pinned_overrides,
    }


@scan_router.post("/project/changes")
async def detect_project_changes(request: ProjectChangesRequest):
    """Detect changed files for a project before starting a differential scan."""
    path = Path(request.path)
    if not path.exists():
        raise HTTPException(status_code=400, detail=f"Path does not exist: {request.path}")
    if not path.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {request.path}")

    try:
        from core.incremental import IncrementalScanManager

        project_path = path.resolve()
        files = [str(f).replace("\\", "/") for f in (request.files or []) if str(f).strip()]
        if not files:
            files = _collect_project_files(project_path)

        manager = IncrementalScanManager(project_path)
        changes = await asyncio.to_thread(manager.detect_changes, files)
        stats = manager.get_stats()
        return {
            "project_path": str(project_path),
            "files_considered": len(files),
            "changes": changes,
            "total_changed": len(changes["added"]) + len(changes["modified"]) + len(changes["deleted"]),
            "total_unchanged": len(changes["unchanged"]),
            "manifest": stats,
        }
    except Exception as e:
        handle_api_error(e, "Failed to detect project changes")


# --- Scan Lifecycle ---

@scan_router.post("/scan", response_model=ScanResponse)
async def start_scan(request: ScanRequest):
    """Start a new code quality scan."""
    path = Path(request.path)
    if not path.exists():
        raise HTTPException(status_code=400, detail=f"Path does not exist: {request.path}")
    if not path.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {request.path}")

    # Validate ruleset path if provided
    if request.ruleset_path:
        rp = Path(request.ruleset_path)
        if not rp.exists():
            raise HTTPException(status_code=400, detail=f"Ruleset does not exist: {request.ruleset_path}")

    job_id, _ = job_manager.create_job(str(path))
    await job_manager.start_job(
        job_id,
        run_scan,
        str(path),
        request.ruleset_path,
        request.baseline_profile,
        request.differential_mode,
        request.changed_files,
        request.pr_mode,
        request.pr_gate_preset,
        request.selected_rules,
        request.project_context_overrides,
        request.runtime_contract_mode,
        request.runtime_route_scope,
        request.runtime_base_url,
        request.runtime_allow_mutating_probes,
        request.runtime_manual_routes,
        profile=request.profile or request.baseline_profile,
    )

    return ScanResponse(job_id=job_id, status="running")


@scan_router.get("/scan/{job_id}")
async def get_scan_status(job_id: str):
    """Get scan status or results."""
    job = job_manager.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")

    result = {"job": job.model_dump()}

    # Include report if completed
    if job.status.value == "completed":
        report = job_manager.get_report(job_id)
        if report:
            result["report"] = report.model_dump()

    return result


@scan_router.get("/scan/{job_id}/events")
async def scan_events(job_id: str):
    """SSE endpoint for real-time scan progress."""
    job = job_manager.get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")

    return StreamingResponse(
        job_manager.subscribe(job_id),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@scan_router.post("/scan/{job_id}/cancel")
async def cancel_scan(job_id: str):
    """Cancel a running scan."""
    success = await job_manager.cancel_job(job_id)

    if not success:
        raise HTTPException(status_code=400, detail="Could not cancel job (may not be running)")

    return {"status": "cancelled", "job_id": job_id}


# --- SARIF & Contracts ---

@scan_router.get("/scan/{job_id}/sarif")
async def get_scan_sarif(job_id: str):
    """Get completed scan findings as SARIF 2.1.0 JSON."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    return findings_to_sarif(report.findings)


@scan_router.get("/scan/{job_id}/runtime-contracts", response_model=RuntimeContractSummary)
async def get_runtime_contracts(job_id: str):
    """Get Runtime Contract Guard summary for a completed scan."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")
    return report.runtime_contracts or RuntimeContractSummary(mode="off")


@scan_router.get("/scan/{job_id}/runtime-contracts/tests")
async def get_runtime_contract_tests(job_id: str):
    """Get generated Runtime Contract Guard test artifacts."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")
    summary = report.runtime_contracts or RuntimeContractSummary(mode="off")
    tests = summary.generated_test_items
    return {
        "tests": [test.model_dump() for test in tests],
        "total": len(tests),
        "generated_tests": summary.generated_tests,
    }


@scan_router.get("/scan/{job_id}/pr-gate")
async def evaluate_scan_pr_gate(
    job_id: str,
    preset: str | None = Query(default=None, description="PR gate preset (startup|balanced|strict)"),
    profile: str | None = Query(default=None, description="Baseline profile override"),
    include_sarif: bool = Query(default=False, description="Include SARIF payload for blocking findings"),
):
    """Evaluate PR gate policy against NEW findings (baseline diff)."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        from core.baseline import baseline_diff_from_report, compare_baseline_snapshot
        from core.pr_gate import evaluate_pr_gate

        diff = baseline_diff_from_report(report, profile=profile or getattr(report, "baseline_profile", None))
        if not diff.has_baseline and not diff.new_fingerprints:
            # Fallback for older reports without baseline metadata.
            diff = compare_baseline_snapshot(
                report.project_path,
                report.findings,
                profile=profile or getattr(report, "baseline_profile", None),
            )
        gate = evaluate_pr_gate(
            report,
            preset_name=preset,
            profile=profile or getattr(report, "baseline_profile", None),
            baseline_diff=diff,
        )
    except Exception as e:
        handle_api_error(e, "Failed to evaluate PR gate")

    payload = {
        "preset": gate.preset,
        "profile": gate.profile,
        "passed": gate.passed,
        "reason": gate.reason,
        "baseline_has_previous": gate.baseline_has_previous,
        "baseline_path": gate.baseline_path,
        "total_new_findings": gate.total_new_findings,
        "eligible_new_findings": gate.eligible_new_findings,
        "blocking_findings_count": gate.blocking_findings_count,
        "blocking_fingerprints": gate.blocking_fingerprints,
        "blocking_findings": [f.model_dump() for f in gate.blocking_findings],
        "by_severity": gate.by_severity,
        "by_rule": gate.by_rule,
    }

    if include_sarif:
        payload["sarif"] = findings_to_sarif(gate.blocking_findings)

    return payload


# --- File Browsing ---

@scan_router.get("/scan/{job_id}/files")
async def get_scan_files(job_id: str):
    """Get list of files with issues."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    return {
        "files": report.file_summaries,
        "total": len(report.file_summaries),
    }


@scan_router.get("/scan/{job_id}/file")
async def get_file_issues(job_id: str, path: str = Query(..., description="File path")):
    """Get issues for a specific file."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    # Find findings for this file
    file_findings = [f for f in report.findings if f.file == path]

    return {
        "path": path,
        "findings": [f.model_dump() for f in file_findings],
        "count": len(file_findings),
    }


@scan_router.get("/scan/{job_id}/file/content")
async def get_file_content(job_id: str, path: str = Query(..., description="File path")):
    """Get file content for code view."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    try:
        file_path = _resolve_project_file(report.project_path, path)
        if not file_path.is_file():
            raise HTTPException(status_code=404, detail=f"File not found: {path}")

        max_bytes = max(1, int(settings.max_file_size_kb or 500)) * 1024
        if file_path.stat().st_size > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File is larger than the code-view limit ({settings.max_file_size_kb} KB)",
            )

        content = await asyncio.to_thread(file_path.read_text, encoding="utf-8", errors="replace")

        return {
            "path": path,
            "content": content,
            "size": len(content),
        }
    except Exception as e:
        handle_api_error(e, f"Failed to read file '{path}'")


@scan_router.get("/scan/{job_id}/analysis-context")
async def get_analysis_context(job_id: str, file: str = Query(..., description="File path")):
    """Get dataflow analysis context for a specific file in the scan."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    # Security check — ensure file path doesn't escape the project (run BEFORE data lookup)
    project_path = Path(report.project_path).resolve()
    requested = Path(project_path / file).resolve()
    try:
        requested.relative_to(project_path)
    except ValueError:
        raise HTTPException(status_code=400, detail="Path escape attempt blocked")

    contexts = (report.analysis_debug or {}).get("analysis_contexts_by_file") or {}
    ctx = contexts.get(file)
    if not ctx:
        raise HTTPException(status_code=404, detail=f"Analysis context not found for: {file}")

    return ctx


# --- Project Intelligence Map & Explainer ---

@scan_router.get("/scan/{job_id}/project-map")
async def get_project_map(job_id: str):
    """Return project intelligence map with lightweight explainer summary."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    artifact = _load_project_map_artifact_for_report(report)
    return {
        "nodes": list(artifact.get("nodes") or []),
        "edges": list(artifact.get("edges") or []),
        "hierarchy": dict(artifact.get("hierarchy") or {}),
        "insights": dict(artifact.get("insights") or {}),
        "explainer": dict(artifact.get("explainer_summary") or {}),
        "meta": dict(artifact.get("meta") or {}),
    }


@scan_router.get("/project-map")
async def get_latest_project_map():
    """Return project map for the latest completed scan."""
    report = _latest_completed_report()
    if report is None:
        raise HTTPException(status_code=404, detail="No completed scan available")

    artifact = _load_project_map_artifact_for_report(report)
    return {
        "job_id": report.id,
        "nodes": list(artifact.get("nodes") or []),
        "edges": list(artifact.get("edges") or []),
        "hierarchy": dict(artifact.get("hierarchy") or {}),
        "insights": dict(artifact.get("insights") or {}),
        "explainer": dict(artifact.get("explainer_summary") or {}),
        "meta": dict(artifact.get("meta") or {}),
    }


@scan_router.get("/scan/{job_id}/project-explainer")
async def get_project_explainer(
    job_id: str,
    entry_type: str | None = Query(default=None),
    entry_id: str | None = Query(default=None),
    framework: str | None = Query(default=None),
    problems_only: bool = Query(default=False),
    include_reverse: bool = Query(default=False),
):
    """Return deep project explainer payload with optional filters."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    artifact = _load_project_map_artifact_for_report(report)
    from core.project_map import filter_explainer_payload

    filtered = filter_explainer_payload(
        artifact,
        entry_type=entry_type,
        entry_id=entry_id,
        framework=framework,
        problems_only=problems_only,
        include_reverse=include_reverse,
    )
    return {"job_id": job_id, **filtered}


@scan_router.get("/project-explainer")
async def get_latest_project_explainer(
    entry_type: str | None = Query(default=None),
    entry_id: str | None = Query(default=None),
    framework: str | None = Query(default=None),
    problems_only: bool = Query(default=False),
    include_reverse: bool = Query(default=False),
):
    """Return deep explainer for the latest completed scan."""
    report = _latest_completed_report()
    if report is None:
        raise HTTPException(status_code=404, detail="No completed scan available")

    artifact = _load_project_map_artifact_for_report(report)
    from core.project_map import filter_explainer_payload

    filtered = filter_explainer_payload(
        artifact,
        entry_type=entry_type,
        entry_id=entry_id,
        framework=framework,
        problems_only=problems_only,
        include_reverse=include_reverse,
    )
    return {"job_id": report.id, **filtered}


# --- Findings & Triage ---

@scan_router.get("/scan/{job_id}/findings/{fingerprint}/explain")
async def explain_finding(job_id: str, fingerprint: str):
    """Return explainability/trust payload for a finding."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    finding = next((f for f in report.findings if str(getattr(f, "fingerprint", "")) == str(fingerprint)), None)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding not found: {fingerprint}")

    trust_payload = {}
    if isinstance(getattr(finding, "metadata", None), dict):
        trust_candidate = finding.metadata.get("trust")
        if isinstance(trust_candidate, dict):
            trust_payload = trust_candidate

    return {
        "fingerprint": finding.fingerprint,
        "rule_id": finding.rule_id,
        "file": finding.file,
        "line_start": finding.line_start,
        "title": finding.title,
        "severity": str(getattr(finding.severity, "value", finding.severity)),
        "classification": str(getattr(finding.classification, "value", finding.classification)),
        "why_flagged": finding.why_flagged or "",
        "why_not_ignored": finding.why_not_ignored or "",
        "evidence_signals": list(getattr(finding, "evidence_signals", []) or []),
        "trust": trust_payload,
    }


@scan_router.get("/scan/{job_id}/findings/{fingerprint}/suggest-fix")
async def suggest_fix_for_finding(job_id: str, fingerprint: str):
    """Return intelligent fix suggestion for one finding."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")

    finding = next((f for f in report.findings if str(getattr(f, "fingerprint", "")) == str(fingerprint)), None)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding not found: {fingerprint}")

    file_path = Path(report.project_path) / finding.file
    if not file_path.exists():
        raise HTTPException(status_code=404, detail=f"File not found: {finding.file}")

    try:
        from core.auto_fix import AutoFixEngine

        content = file_path.read_text(encoding="utf-8", errors="replace")
        project_context = {}
        if isinstance(getattr(report, "analysis_debug", None), dict):
            project_context = dict(report.analysis_debug.get("project_context") or {})
        engine = AutoFixEngine(project_context=project_context)
        fix = engine.get_fix_suggestion(finding, content)
        return {
            "fingerprint": finding.fingerprint,
            "rule_id": finding.rule_id,
            "has_fix": fix is not None,
            "fix": FixSuggestionResponse(**fix.to_dict()).model_dump() if fix else None,
        }
    except Exception as e:
        handle_api_error(e, f"Failed to suggest fix for '{finding.fingerprint}'")


@scan_router.get("/scan/{job_id}/triage")
async def get_scan_triage(job_id: str):
    """Return triage-plan projection from report."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")
    return {
        "triage_plan": [item.model_dump() for item in (getattr(report, "triage_plan", []) or [])],
        "top_5_first": list(getattr(report, "top_5_first", []) or []),
        "safe_to_defer": list(getattr(report, "safe_to_defer", []) or []),
    }


@scan_router.post("/scan/{job_id}/findings/{fingerprint}/status")
async def update_finding_status(job_id: str, fingerprint: str, request: FindingStatusUpdateRequest):
    """Track finding status for project intelligence (advisory memory)."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Report not found: {job_id}")
    finding = next((f for f in report.findings if str(getattr(f, "fingerprint", "")) == str(fingerprint)), None)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding not found: {fingerprint}")

    status = str(request.status or "").strip().lower()
    if status not in {"open", "in_progress", "fixed", "skipped"}:
        raise HTTPException(status_code=400, detail="Invalid status; use open|in_progress|fixed|skipped")

    try:
        from core.project_memory import ProjectIntelligenceManager

        manager = ProjectIntelligenceManager()
        memory = manager.record_finding_status(
            report.project_path,
            rule_id=finding.rule_id,
            status=status,
        )
        return {
            "status": "updated",
            "fingerprint": finding.fingerprint,
            "rule_id": finding.rule_id,
            "finding_status": status,
            "note": request.note or "",
            "memory_updated_at": memory.updated_at,
            "project_hash": memory.project_hash,
        }
    except Exception as e:
        handle_api_error(e, f"Failed to update finding status for '{fingerprint}'")


@scan_router.post("/findings/{fingerprint}/feedback")
@scan_router.post("/scan/{job_id}/findings/{fingerprint}/feedback")
async def submit_finding_feedback(
    fingerprint: str,
    request: FindingFeedbackRequest,
    job_id: str | None = None,
):
    """Record false-positive/not-actionable/correct feedback for a scan finding."""
    feedback_type = str(request.feedback_type or "").strip().lower()
    if feedback_type not in {"false_positive", "not_actionable", "correct"}:
        raise HTTPException(status_code=400, detail="Invalid feedback_type")

    report = None
    if job_id:
        report = job_manager.get_report(job_id)
    if report is None:
        report = _latest_completed_report()
    if report is None:
        raise HTTPException(status_code=404, detail="No completed scan available")

    finding = next((f for f in report.findings if str(getattr(f, "fingerprint", "")) == str(fingerprint)), None)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding not found: {fingerprint}")

    try:
        from core.fp_feedback import FeedbackBusyError, FeedbackStore

        store = FeedbackStore()
        store.record(
            fingerprint=fingerprint,
            rule_id=finding.rule_id,
            project_hash=fast_hash_hex(str(Path(report.project_path).resolve()), length=16),
            feedback_type=feedback_type,
        )
        return {"status": "recorded"}
    except FeedbackBusyError:
        return Response(
            content='{"status":"busy","retry_after":2}',
            status_code=409,
            media_type="application/json",
        )
    except Exception as e:
        handle_api_error(e, f"Failed to record feedback for '{fingerprint}'")


@scan_router.get("/feedback/summary")
async def get_feedback_summary(project_hash: str | None = Query(None)):
    """Return aggregated feedback counters grouped by rule id, optionally scoped by project_hash."""
    try:
        from core.fp_feedback import FeedbackBusyError, FeedbackStore

        store = FeedbackStore()
        return {"by_rule": store.summary(project_hash=project_hash)}
    except FeedbackBusyError:
        return Response(
            content='{"status":"busy","retry_after":2}',
            status_code=409,
            media_type="application/json",
        )
    except Exception as e:
        handle_api_error(e, "Failed to summarize feedback")

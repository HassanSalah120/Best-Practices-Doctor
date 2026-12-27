"""Common models and helper functions for API routers."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, Field

from config import settings
from core.job_manager import CancellationToken, JobManager, job_manager
from core.pipeline import ScanPipelineRequest, run_scan_pipeline
from schemas.report import ScanReport

logger = logging.getLogger("bpd.api")


def handle_api_error(exc: Exception, context_msg: str, status_code: int = 500) -> None:
    """Log contextual details and re-raise or translate exceptions appropriately."""
    if isinstance(exc, HTTPException):
        raise exc
    if isinstance(exc, FileNotFoundError):
        logger.warning("%s: file not found: %s", context_msg, exc)
        raise HTTPException(status_code=404, detail=f"{context_msg}: {exc}")
    if isinstance(exc, (ValueError, KeyError)):
        logger.warning("%s: invalid request data: %s", context_msg, exc)
        raise HTTPException(status_code=400, detail=f"{context_msg}: {exc}")
    if isinstance(exc, PermissionError):
        logger.error("%s: permission denied: %s", context_msg, exc)
        raise HTTPException(status_code=403, detail=f"{context_msg}: {exc}")
    logger.exception("%s: unexpected error: %s", context_msg, exc)
    raise HTTPException(status_code=status_code, detail=f"{context_msg}: {exc}")


# --- Request/Response Models ---

class ScanRequest(BaseModel):
    """Request to start a scan."""
    path: str
    profile: str | None = None
    ruleset_path: str | None = None
    baseline_profile: str | None = None
    differential_mode: bool = False
    changed_files: list[str] | None = None
    pr_mode: bool = False
    pr_gate_preset: str | None = None
    selected_rules: list[str] | None = None  # For advanced profile: only run these rules
    project_context_overrides: dict[str, object] | None = None
    runtime_contract_mode: Literal["off", "static", "hybrid"] = "static"
    runtime_route_scope: Literal["all", "changed_critical", "manual"] = "all"
    runtime_base_url: str | None = None
    runtime_allow_mutating_probes: bool = False
    runtime_manual_routes: list[str] | None = None


class ContextSuggestRequest(BaseModel):
    """Request payload for pre-scan project context suggestion."""
    path: str
    ruleset_path: str | None = None


class ProjectChangesRequest(BaseModel):
    """Request payload for changed-files scan preflight."""
    path: str
    files: list[str] | None = None


class ScanResponse(BaseModel):
    """Response after starting a scan."""
    job_id: str
    status: str


class ErrorResponse(BaseModel):
    """Error response."""
    error: str
    details: str | None = None


class ActiveRulesetProfileRequest(BaseModel):
    name: str = Field(..., description="Active ruleset profile name (e.g., startup, balanced, strict)")


class BaselineCompareResponse(BaseModel):
    profile: str
    baseline_path: str
    has_baseline: bool
    new_findings_count: int
    resolved_findings_count: int
    unchanged_findings_count: int
    new_finding_fingerprints: list[str] = Field(default_factory=list)
    resolved_finding_fingerprints: list[str] = Field(default_factory=list)
    unchanged_finding_fingerprints: list[str] = Field(default_factory=list)
    new_counts_by_severity: dict[str, int] = Field(default_factory=dict)
    resolved_counts_by_severity: dict[str, int] = Field(default_factory=dict)
    unchanged_counts_by_severity: dict[str, int] = Field(default_factory=dict)


class FindingStatusUpdateRequest(BaseModel):
    """Update finding work status for project intelligence tracking."""
    status: str = Field(..., description="open|in_progress|fixed|skipped")
    note: str = ""


class FindingFeedbackRequest(BaseModel):
    """One-click feedback payload for false-positive collection."""
    feedback_type: str = Field(..., description="false_positive|not_actionable|correct")


class SuppressionRequest(BaseModel):
    """Request to add a suppression."""
    fingerprint: str | None = None
    rule_id: str = ""
    file_pattern: str = ""
    file: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    reason: str = ""
    until: str | None = None  # ISO date string
    created_by: str = ""


class SuppressionResponse(BaseModel):
    """Response for suppression operations."""
    id: str
    rule_id: str
    file_pattern: str
    line_start: int | None
    line_end: int | None
    reason: str
    until: str | None
    created_at: str
    created_by: str


class FixSuggestionResponse(BaseModel):
    """Response for fix suggestion."""
    rule_id: str
    title: str
    description: str
    original_code: str
    fixed_code: str
    line_start: int
    line_end: int
    confidence: float
    auto_applicable: bool
    strategy: str = "risky"
    confidence_breakdown: dict[str, float] = Field(default_factory=dict)
    why_correct_for_project: str = ""
    risk_notes: str = ""
    requires_human_review: bool = True
    diff: str


# --- Common Helper Functions ---

def _suggest_overrides_from_context_payload(payload: dict[str, object]) -> dict[str, object]:
    project_type = str(payload.get("project_type") or payload.get("project_business_context") or "unknown").strip()
    architecture_style = str(payload.get("architecture_style") or payload.get("backend_architecture_profile") or "unknown").strip()
    capabilities_payload = payload.get("capabilities") or payload.get("backend_capabilities") or {}
    expectations_payload = payload.get("team_expectations") or payload.get("backend_team_expectations") or {}

    overrides: dict[str, object] = {}
    if project_type and project_type != "unknown":
        overrides["project_type"] = project_type
    if architecture_style and architecture_style != "unknown":
        overrides["architecture_profile"] = architecture_style

    capabilities: dict[str, bool] = {}
    if isinstance(capabilities_payload, dict):
        for key, info in capabilities_payload.items():
            if not isinstance(info, dict):
                continue
            enabled = bool(info.get("enabled", False))
            confidence = float(info.get("confidence", 0.0) or 0.0)
            if enabled and confidence >= 0.55:
                capabilities[str(key)] = True
    if capabilities:
        overrides["capabilities"] = capabilities

    expectations: dict[str, bool] = {}
    if isinstance(expectations_payload, dict):
        for key, info in expectations_payload.items():
            if not isinstance(info, dict):
                continue
            enabled = bool(info.get("enabled", False))
            confidence = float(info.get("confidence", 0.0) or 0.0)
            if enabled and confidence >= 0.6:
                expectations[str(key)] = True
    if expectations:
        overrides["team_expectations"] = expectations

    return overrides


def _pin_overrides_from_context_payload(payload: dict[str, object]) -> dict[str, object]:
    """
    Build an explicit context snapshot from detected payload.

    Unlike suggestion mode, this keeps both enabled and disabled capability/team
    states so subsequent rescans stay stable even when heuristic detection shifts.
    """
    project_type = str(payload.get("project_type") or payload.get("project_business_context") or "unknown").strip()
    architecture_style = str(payload.get("architecture_style") or payload.get("backend_architecture_profile") or "unknown").strip()
    capabilities_payload = payload.get("capabilities") or payload.get("backend_capabilities") or {}
    expectations_payload = payload.get("team_expectations") or payload.get("backend_team_expectations") or {}

    overrides: dict[str, object] = {"context_lock_mode": "pinned_detected_snapshot"}
    if project_type and project_type != "unknown":
        overrides["project_type"] = project_type
    if architecture_style and architecture_style != "unknown":
        overrides["architecture_profile"] = architecture_style

    capabilities: dict[str, bool] = {}
    if isinstance(capabilities_payload, dict):
        for key, info in capabilities_payload.items():
            if not isinstance(info, dict):
                continue
            capabilities[str(key)] = bool(info.get("enabled", False))
    if capabilities:
        overrides["capabilities"] = capabilities

    expectations: dict[str, bool] = {}
    if isinstance(expectations_payload, dict):
        for key, info in expectations_payload.items():
            if not isinstance(info, dict):
                continue
            expectations[str(key)] = bool(info.get("enabled", False))
    if expectations:
        overrides["team_expectations"] = expectations

    return overrides


def _resolve_project_file(project_path: str, rel_path: str) -> Path:
    project_root = Path(project_path).resolve()
    full_path = (project_root / rel_path).resolve()
    try:
        full_path.relative_to(project_root)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Path escapes project root") from exc
    return full_path


def _collect_project_files(project_path: Path) -> list[str]:
    from core.project_inventory import discover_project_files

    try:
        import pathspec

        spec = pathspec.GitIgnoreSpec.from_lines(settings.default_ignore_patterns)
        should_ignore = lambda rel: spec.match_file(rel.replace("\\", "/"))  # noqa: E731
    except Exception:
        ignore_patterns = ("/vendor/", "/node_modules/", "/bower_components/", "/.git/", "/storage/", "/bootstrap/cache/", "/public/dist/assets/")
        should_ignore = lambda rel: any(p in rel.replace("\\", "/") for p in ignore_patterns)  # noqa: E731

    allowed_suffixes = {
        ".php",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".vue",
        ".css",
        ".scss",
        ".blade.php",
    }
    files: list[str] = []
    for rel in discover_project_files(project_path):
        if should_ignore(rel):
            continue
        if not any(rel.endswith(suffix) for suffix in allowed_suffixes):
            continue
        files.append(rel)
    return sorted(files)


def _latest_completed_report() -> ScanReport | None:
    reports = list(getattr(job_manager, "_reports", {}).values())
    if not reports:
        return None
    return reports[-1]


def _load_project_map_artifact_for_report(report: ScanReport) -> dict:
    from core.project_map import (
        ProjectMapArtifactStore,
        build_minimal_artifact_from_report,
    )

    store = ProjectMapArtifactStore()
    artifact = store.load_by_scan(project_path=report.project_path, scan_id=report.id)
    if isinstance(artifact, dict):
        return artifact
    return build_minimal_artifact_from_report(report)


async def run_scan(
    project_path: str,
    ruleset_path: str | None,
    baseline_profile: str | None,
    differential_mode: bool,
    changed_files: list[str] | None,
    pr_mode: bool,
    pr_gate_preset: str | None,
    selected_rules: list[str] | None,
    project_context_overrides: dict[str, object] | None,
    runtime_contract_mode: str,
    runtime_route_scope: str,
    runtime_base_url: str | None,
    runtime_allow_mutating_probes: bool,
    runtime_manual_routes: list[str] | None,
    job_id: str,
    token: CancellationToken,
    manager: JobManager,
    profile: str | None = None,
) -> ScanReport:
    """Thin adapter that forwards scan execution to the composable pipeline."""
    effective_profile = profile or baseline_profile
    pipeline_request = ScanPipelineRequest(
        project_path=project_path,
        ruleset_path=ruleset_path,
        baseline_profile=effective_profile,
        differential_mode=differential_mode,
        changed_files=changed_files,
        pr_mode=pr_mode,
        pr_gate_preset=pr_gate_preset,
        selected_rules=selected_rules,
        project_context_overrides=project_context_overrides,
        profile=effective_profile,
        runtime_contract_mode=runtime_contract_mode,
        runtime_route_scope=runtime_route_scope,
        runtime_base_url=runtime_base_url,
        runtime_allow_mutating_probes=runtime_allow_mutating_probes,
        runtime_manual_routes=runtime_manual_routes,
    )
    return await run_scan_pipeline(
        pipeline_request,
        job_id=job_id,
        token=token,
        manager=manager,
    )

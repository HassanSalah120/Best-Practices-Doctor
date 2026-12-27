"""
API Routes Aggregator
Mounts bounded sub-routers under the /api prefix and re-exports common models.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends

from api.auth import verify_token
from api.common import (
    ActiveRulesetProfileRequest,
    BaselineCompareResponse,
    ContextSuggestRequest,
    ErrorResponse,
    FindingFeedbackRequest,
    FindingStatusUpdateRequest,
    FixSuggestionResponse,
    ProjectChangesRequest,
    ScanRequest,
    ScanResponse,
    SuppressionRequest,
    SuppressionResponse,
    _collect_project_files,
    _latest_completed_report,
    _load_project_map_artifact_for_report,
    _pin_overrides_from_context_payload,
    _resolve_project_file,
    _suggest_overrides_from_context_payload,
    run_scan,
)
from api.remediation_routes import remediation_router
from api.routers import (
    agent_rules_router,
    ai_router,
    baseline_router,
    fix_router,
    history_router,
    incremental_router,
    ruleset_router,
    scan_router,
    suppression_router,
)

router = APIRouter(prefix="/api", dependencies=[Depends(verify_token)])

# Mount bounded sub-routers
router.include_router(scan_router)
router.include_router(agent_rules_router)
router.include_router(baseline_router)
router.include_router(suppression_router)
router.include_router(fix_router)
router.include_router(ruleset_router)
router.include_router(history_router)
router.include_router(incremental_router)
router.include_router(ai_router)
router.include_router(remediation_router)

__all__ = [
    "router",
    "ScanRequest",
    "ContextSuggestRequest",
    "ProjectChangesRequest",
    "ScanResponse",
    "ErrorResponse",
    "ActiveRulesetProfileRequest",
    "BaselineCompareResponse",
    "FindingStatusUpdateRequest",
    "FindingFeedbackRequest",
    "SuppressionRequest",
    "SuppressionResponse",
    "FixSuggestionResponse",
    "run_scan",
    "_resolve_project_file",
    "_collect_project_files",
    "_suggest_overrides_from_context_payload",
    "_pin_overrides_from_context_payload",
    "_latest_completed_report",
    "_load_project_map_artifact_for_report",
]

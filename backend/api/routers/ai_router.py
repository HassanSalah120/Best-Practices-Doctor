"""AI audit and provider status routes."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException

from ai import (
    AiAnalysisResponse,
    AiAnalyzeRequest,
    AiConfigurationError,
    AiConsentRequired,
    AiProviderFailure,
    AiProviderStatus,
    ai_analysis_service,
)
from core.job_manager import job_manager

ai_router = APIRouter()


@ai_router.get("/ai/status", response_model=AiProviderStatus)
async def get_ai_provider_status():
    """Return local AI configuration and privacy requirements without exposing credentials."""
    return ai_analysis_service.status()


@ai_router.get("/ai/models")
async def get_ai_models():
    """Verify configured model availability against OpenCode's model catalogue."""
    try:
        models = await ai_analysis_service.list_models()
    except AiConfigurationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AiProviderFailure as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    return {"models": models, "count": len(models)}


@ai_router.post("/scan/{job_id}/ai-analyze", response_model=AiAnalysisResponse)
async def ai_analyze_scan(job_id: str, request: AiAnalyzeRequest):
    """Run an explicit, consent-gated AI audit over a completed scan report."""
    report = job_manager.get_report(job_id)
    if not report:
        raise HTTPException(status_code=404, detail=f"Completed report not found: {job_id}")
    try:
        return await ai_analysis_service.analyze(job_id, report, request)
    except AiConsentRequired as exc:
        raise HTTPException(status_code=428, detail=str(exc)) from exc
    except AiConfigurationError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except AiProviderFailure as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@ai_router.get("/scan/{job_id}/ai-analysis", response_model=AiAnalysisResponse)
async def get_latest_ai_analysis(job_id: str):
    """Return the latest in-memory AI analysis for this scan without making a provider call."""
    if not job_manager.get_report(job_id):
        raise HTTPException(status_code=404, detail=f"Completed report not found: {job_id}")
    result = await ai_analysis_service.latest(job_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"No AI analysis is available for scan: {job_id}")
    return result

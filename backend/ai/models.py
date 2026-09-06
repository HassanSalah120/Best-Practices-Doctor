"""Validated request, provider-output, and API response models for AI analysis."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import AliasChoices, BaseModel, ConfigDict, Field


AiConfidence = Literal["high", "medium", "low"]
AiVerdict = Literal["fix", "verify", "likely_false_positive", "defer"]
AiDecisionOrigin = Literal["model", "not_assessed"]


class AiAnalyzeRequest(BaseModel):
    """Controls an explicit, post-scan AI review."""

    goal: str = Field(
        default=(
            "Audit every included finding against the supplied evidence, prioritize confirmed work, "
            "and identify likely false positives without relying on path or naming conventions alone."
        ),
        min_length=1,
        max_length=4_000,
        validation_alias=AliasChoices("goal", "prompt"),
    )
    detect_false_positives: bool = Field(
        default=True,
        validation_alias=AliasChoices("detect_false_positives", "detect_fps"),
    )
    include_source: bool = True
    external_data_acknowledged: bool = False
    source_upload_acknowledged: bool = False
    model: str | None = Field(default=None, max_length=120)
    max_findings: int = Field(default=200, ge=1, le=500)
    force: bool = False


class AiProviderStatus(BaseModel):
    configured: bool
    provider: str = "opencode-zen"
    model: str = "big-pickle"
    endpoint: str = ""
    models_endpoint: str = ""
    allowed_models: list[str] = Field(default_factory=list)
    external_data_requires_consent: bool = True
    source_upload_requires_consent: bool = True
    privacy_notice: str
    configuration_error: str | None = None


class AiModelDecision(BaseModel):
    """Strict contract accepted from the model for one exact finding."""

    model_config = ConfigDict(extra="forbid")

    fingerprint: str = Field(min_length=1, max_length=200)
    verdict: AiVerdict
    confidence: AiConfidence
    summary: str = Field(min_length=1, max_length=600)
    evidence: list[str] = Field(default_factory=list, max_length=6)
    rationale: str = Field(default="", max_length=1_200)
    recommended_action: str = Field(default="", max_length=1_200)


class AiModelBatchResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decisions: list[AiModelDecision]
    patterns: list[str] = Field(default_factory=list, max_length=8)


class AiFindingDecision(AiModelDecision):
    rule_id: str
    file: str
    line: int | None = None
    severity: str
    classification: str
    origin: AiDecisionOrigin = "model"


class AiAnalysisCoverage(BaseModel):
    total_findings: int = 0
    selected_findings: int = 0
    model_assessed_findings: int = 0
    not_assessed_findings: int = 0
    omitted_findings: int = 0
    source_files_included: int = 0
    source_snippets_included: int = 0
    source_snippets_omitted: int = 0
    redactions_applied: int = 0
    batches_total: int = 0
    batches_succeeded: int = 0
    batches_failed: int = 0


class AiAnalysisResponse(BaseModel):
    job_id: str
    provider: str = "opencode-zen"
    model: str
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    analysis_quality: Literal["complete", "partial", "not_required"]
    cached: bool = False
    source_shared: bool = False
    summary: list[str] = Field(default_factory=list)
    decisions: list[AiFindingDecision] = Field(default_factory=list)
    patterns: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    coverage: AiAnalysisCoverage = Field(default_factory=AiAnalysisCoverage)
    usage: dict[str, int] = Field(default_factory=dict)
    analysis: str = ""

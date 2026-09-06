from types import SimpleNamespace

import pytest

from ai.context import build_evidence_plan
from ai.models import AiAnalyzeRequest, AiModelBatchResponse
from ai.provider import OpenCodeClient, OpenCodeConfig, OpenCodeRequestError
from ai.redaction import redact_payload, redact_source, source_file_is_sensitive
from ai.service import AiAnalysisService, AiConsentRequired


class _StubConfig:
    model = "big-pickle"

    @staticmethod
    def validate() -> None:
        return None


class _StubProvider:
    config = _StubConfig()

    def resolve_model(self, requested_model: str | None) -> str:
        assert requested_model in {None, "big-pickle"}
        return "big-pickle"

    async def analyze(self, *, model: str, system_prompt: str, user_prompt: str):
        assert model == "big-pickle"
        assert "Findings are hypotheses" in system_prompt
        assert "fp-real" in user_prompt
        return (
            AiModelBatchResponse.model_validate(
                {
                    "decisions": [
                        {
                            "fingerprint": "fp-real",
                            "verdict": "fix",
                            "confidence": "high",
                            "summary": "The supplied evidence supports a real defect.",
                            "evidence": ["The rule evidence and source agree."],
                            "rationale": "The flagged behavior is present in the supplied context.",
                            "recommended_action": "Apply the smallest scoped fix.",
                        },
                        {
                            "fingerprint": "invented-fingerprint",
                            "verdict": "fix",
                            "confidence": "high",
                            "summary": "Invented model output.",
                            "evidence": [],
                            "rationale": "",
                            "recommended_action": "",
                        },
                    ],
                    "patterns": ["Shared evidence-backed pattern"],
                }
            ),
            {"prompt_tokens": 100, "completion_tokens": 40},
        )


class _SplitRecoveryProvider:
    config = _StubConfig()

    def resolve_model(self, requested_model: str | None) -> str:
        return "big-pickle"

    async def analyze(self, *, model: str, system_prompt: str, user_prompt: str):
        import json

        findings = json.loads(user_prompt)["findings"]
        if len(findings) > 2:
            raise OpenCodeRequestError("synthetic oversized batch")
        return (
            AiModelBatchResponse.model_validate(
                {
                    "decisions": [
                        {
                            "fingerprint": finding["fingerprint"],
                            "verdict": "verify",
                            "confidence": "medium",
                            "summary": "Recovered decision.",
                            "evidence": ["Batch was retried with bounded context."],
                            "rationale": "The smaller batch completed.",
                            "recommended_action": "Verify the supplied source context.",
                        }
                        for finding in findings
                    ],
                    "patterns": [],
                }
            ),
            {},
        )


def _finding(fingerprint: str, line: int) -> SimpleNamespace:
    return SimpleNamespace(
        fingerprint=fingerprint,
        rule_id="example-rule",
        file="src/example.php",
        line_start=line,
        line_end=line,
        severity="high",
        classification="defect",
        category="maintainability",
        confidence=0.9,
        title="Example finding",
        description="Example description",
        why_flagged="Evidence matched",
        why_not_ignored="No exclusion matched",
        why_it_matters="Behavior can fail",
        suggested_fix="Correct the behavior",
        evidence_signals=["signal"],
        metadata={},
    )


def test_redaction_removes_common_secret_forms() -> None:
    source = 'API_KEY="top-secret-value"\nAuthorization: Bearer abcdefghijklmnopqrstuvwxyz\n'

    result = redact_source(source)

    assert "top-secret-value" not in result.text
    assert "abcdefghijklmnopqrstuvwxyz" not in result.text
    assert result.replacements == 2


def test_redaction_preserves_password_types_and_validation_rules() -> None:
    source = "type Props = { password: string };\n'password' => ['required', 'min:12'];\n"

    result = redact_source(source)

    assert result.text == source
    assert result.replacements == 0


def test_redaction_removes_additional_token_formats() -> None:
    source = (
        'password = "literal password with spaces"\n'
        "AWS_KEY=AKIA1234567890ABCDEF\n"
        "token=eyJabcdefghijk.abcdefghijkl.abcdefghijkl\n"
    )

    result = redact_source(source)

    assert "literal password" not in result.text
    assert "AKIA1234567890ABCDEF" not in result.text
    assert "eyJabcdefghijk" not in result.text
    assert result.replacements == 3


def test_recursive_redaction_covers_finding_metadata() -> None:
    payload, replacements = redact_payload(
        {"metadata": {"authorization": "Bearer abcdefghijklmnopqrstuvwxyz"}, "items": ["safe"]},
    )

    assert "abcdefghijklmnopqrstuvwxyz" not in str(payload)
    assert replacements == 1


@pytest.mark.parametrize("path", [".env", ".env.production", "certs/app.pem", "id_rsa", ".npmrc", "auth.json"])
def test_secret_bearing_files_are_never_uploaded(path: str) -> None:
    assert source_file_is_sensitive(path)


@pytest.mark.asyncio
async def test_finding_metadata_upload_requires_explicit_consent(tmp_path) -> None:
    report = SimpleNamespace(project_path=str(tmp_path), findings=[_finding("fp-real", 1)], analysis_debug={})
    service = AiAnalysisService(provider=_StubProvider())

    with pytest.raises(AiConsentRequired):
        await service.analyze(
            "job-0",
            report,
            AiAnalyzeRequest(include_source=False, external_data_acknowledged=False),
        )


@pytest.mark.asyncio
async def test_source_upload_requires_explicit_consent(tmp_path) -> None:
    report = SimpleNamespace(project_path=str(tmp_path), findings=[_finding("fp-real", 1)], analysis_debug={})
    service = AiAnalysisService(provider=_StubProvider())

    with pytest.raises(AiConsentRequired):
        await service.analyze(
            "job-1",
            report,
            AiAnalyzeRequest(
                include_source=True,
                external_data_acknowledged=True,
                source_upload_acknowledged=False,
            ),
        )


@pytest.mark.asyncio
async def test_service_rejects_unknown_fingerprints_and_exposes_missing_decisions(tmp_path) -> None:
    report = SimpleNamespace(
        project_path=str(tmp_path),
        findings=[_finding("fp-real", 1), _finding("fp-missing", 2)],
        analysis_debug={"project_context": {"project_type": "api"}},
    )
    service = AiAnalysisService(provider=_StubProvider())

    result = await service.analyze(
        "job-2",
        report,
        AiAnalyzeRequest(include_source=False, external_data_acknowledged=True),
    )

    assert result.analysis_quality == "partial"
    assert result.coverage.model_assessed_findings == 1
    assert result.coverage.not_assessed_findings == 1
    assert [item.fingerprint for item in result.decisions] == ["fp-real", "fp-missing"]
    assert result.decisions[0].origin == "model"
    assert result.decisions[1].origin == "not_assessed"
    assert any("unknown fingerprints" in warning for warning in result.warnings)
    assert result.usage == {"prompt_tokens": 100, "completion_tokens": 40}


@pytest.mark.asyncio
async def test_identical_request_uses_cached_result(tmp_path) -> None:
    report = SimpleNamespace(project_path=str(tmp_path), findings=[_finding("fp-real", 1)], analysis_debug={})
    service = AiAnalysisService(provider=_StubProvider())
    request = AiAnalyzeRequest(include_source=False, external_data_acknowledged=True)

    first = await service.analyze("job-3", report, request)
    second = await service.analyze("job-3", report, request)

    assert first.cached is False
    assert second.cached is True


@pytest.mark.asyncio
async def test_invalid_batch_is_split_without_losing_findings(tmp_path) -> None:
    findings = [_finding(f"fp-{index}", index) for index in range(1, 7)]
    report = SimpleNamespace(project_path=str(tmp_path), findings=findings, analysis_debug={})
    service = AiAnalysisService(provider=_SplitRecoveryProvider())

    result = await service.analyze(
        "job-4",
        report,
        AiAnalyzeRequest(include_source=False, external_data_acknowledged=True),
    )

    assert result.analysis_quality == "complete"
    assert result.coverage.model_assessed_findings == 6
    assert result.coverage.not_assessed_findings == 0
    assert result.coverage.batches_failed == 0
    assert any("smaller groups" in warning for warning in result.warnings)


def test_evidence_plan_includes_related_inertia_page_source(tmp_path) -> None:
    controller = tmp_path / "app" / "Http" / "Controllers" / "AdminController.php"
    page = tmp_path / "resources" / "js" / "pages" / "AdminPage.tsx"
    controller.parent.mkdir(parents=True)
    page.parent.mkdir(parents=True)
    controller.write_text(
        "<?php return Inertia::render('AdminPage', ['items' => []]);\n",
        encoding="utf-8",
    )
    page.write_text(
        "function Dialog({ onClose }: { onClose: () => void }) { return null; }\n"
        "export default function AdminPage({ items = [] }: { items?: object[] }) { return null; }\n",
        encoding="utf-8",
    )
    finding = _finding("fp-inertia", 1)
    finding.file = "app/Http/Controllers/AdminController.php"
    finding.metadata = {"page_file": "resources/js/pages/AdminPage.tsx"}
    report = SimpleNamespace(project_path=str(tmp_path), findings=[finding], analysis_debug={})

    plan = build_evidence_plan(report, include_source=True, max_findings=10)

    assert plan.source_files == {
        "app/Http/Controllers/AdminController.php",
        "resources/js/pages/AdminPage.tsx",
    }
    assert "export default function AdminPage" in "\n".join(
        str(snippet["content"]) for snippet in plan.batches[0].source_snippets
    )


@pytest.mark.asyncio
async def test_provider_retries_empty_completion_with_stricter_instruction() -> None:
    client = OpenCodeClient(
        OpenCodeConfig(
            api_key="test-key",
            base_url="http://localhost:8000/v1",
            model="big-pickle",
            allowed_models=("big-pickle",),
        )
    )
    calls = 0

    async def fake_completion(payload):
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"choices": [{"message": {"content": ""}}], "usage": {"completion_tokens": 10}}
        assert "previous completion was empty or invalid" in payload["messages"][-1]["content"]
        return {
            "choices": [
                {
                    "message": {
                        "content": (
                            '{"decisions":[{"fingerprint":"fp-1","verdict":"verify",'
                            '"confidence":"medium","summary":"Verify it.","evidence":[],'
                            '"rationale":"Context is limited.","recommended_action":"Inspect source."}],' 
                            '"patterns":[]}'
                        )
                    }
                }
            ],
            "usage": {"completion_tokens": 20},
        }

    client._chat_completion = fake_completion  # type: ignore[method-assign]

    response, usage = await client.analyze(model="big-pickle", system_prompt="system", user_prompt="user")

    assert response.decisions[0].fingerprint == "fp-1"
    assert calls == 2
    assert usage["completion_tokens"] == 30

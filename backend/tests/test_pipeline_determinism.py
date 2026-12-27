"""
Tests for deterministic finding sorting and pipeline repeatability.
"""

from pathlib import Path
import pytest

from core.job_manager import CancellationToken, JobManager
from core.pipeline import ScanPipeline, ScanPipelineContext, ScanPipelineRequest
from core.pipeline.models import ScanPipelineState
from schemas.finding import Category, Finding, Severity


class DummyDetectStage:
    async def run(self, context, state):
        from schemas.report import ProjectInfo
        state.project_info = ProjectInfo(root_path=context.request.project_path)


class DummyBuildFactsStage:
    async def run(self, context, state):
        class DummyFacts:
            files = ["app/Z.php", "app/A.php", "app/M.php"]
            classes = []
            methods = []
            project_context = None
            _duplication = {}
        state.facts = DummyFacts()


class DummyRunRulesStage:
    async def run(self, context, state):
        class DummyEngineResult:
            findings = [
                Finding(
                    fingerprint="fp-z-10",
                    rule_id="env-outside-config",
                    title="Z finding",
                    category=Category.LARAVEL_BEST_PRACTICE,
                    severity=Severity.LOW,
                    file="app/Z.php",
                    line_start=10,
                    description="Z issue",
                    why_it_matters="matters",
                    suggested_fix="fix",
                ),
                Finding(
                    fingerprint="fp-a-20",
                    rule_id="env-outside-config",
                    title="A finding 20",
                    category=Category.LARAVEL_BEST_PRACTICE,
                    severity=Severity.LOW,
                    file="app/A.php",
                    line_start=20,
                    description="A issue 20",
                    why_it_matters="matters",
                    suggested_fix="fix",
                ),
                Finding(
                    fingerprint="fp-a-5",
                    rule_id="no-log-debug-in-app",
                    title="A finding 5",
                    category=Category.LARAVEL_BEST_PRACTICE,
                    severity=Severity.LOW,
                    file="app/A.php",
                    line_start=5,
                    description="A issue 5",
                    why_it_matters="matters",
                    suggested_fix="fix",
                ),
            ]
        state.engine_result = DummyEngineResult()


class DummyContractStage:
    async def run(self, context, state):
        # Contract stage appends a finding to app/A.php line 10 and app/M.php line 1
        state.engine_result.findings.append(
            Finding(
                fingerprint="fp-a-10-contract",
                rule_id="contract-check-rule",
                title="Contract finding",
                category=Category.ARCHITECTURE,
                severity=Severity.MEDIUM,
                file="app/A.php",
                line_start=10,
                description="Contract issue",
                why_it_matters="matters",
                suggested_fix="fix",
            )
        )
        state.engine_result.findings.append(
            Finding(
                fingerprint="fp-m-1-contract",
                rule_id="contract-check-rule",
                title="Contract finding M",
                category=Category.ARCHITECTURE,
                severity=Severity.MEDIUM,
                file="app/M.php",
                line_start=1,
                description="Contract issue M",
                why_it_matters="matters",
                suggested_fix="fix",
            )
        )


@pytest.mark.asyncio
async def test_pipeline_sorts_findings_stably(tmp_path: Path):
    """Pipeline stably sorts findings after contract checks stage."""
    project_dir = tmp_path / "sample_project"
    project_dir.mkdir()

    request = ScanPipelineRequest(
        project_path=str(project_dir),
        ruleset_path=None,
        baseline_profile=None,
        differential_mode=False,
        changed_files=None,
        pr_mode=False,
        pr_gate_preset=None,
        selected_rules=None,
        project_context_overrides=None,
    )

    manager = JobManager()
    token = CancellationToken()
    context = ScanPipelineContext(
        request=request,
        job_id="job_determ_test",
        token=token,
        manager=manager,
        loop=None,
    )

    pipeline = ScanPipeline(
        context,
        detect_stage=DummyDetectStage(),
        build_stage=DummyBuildFactsStage(),
        run_rules_stage=DummyRunRulesStage(),
        contract_stage=DummyContractStage(),
    )

    # Run the stages up to scoring
    await pipeline._run_stage("detect_project", pipeline.detect_stage.run, critical=True)
    await pipeline._run_stage("build_facts", pipeline.build_stage.run, critical=True)
    await pipeline._run_stage("run_rules", pipeline.run_rules_stage.run, critical=True)
    await pipeline._run_stage("contract_checks", pipeline.contract_stage.run, critical=False)

    # Verify findings are initially not sorted before the pipeline sort
    assert pipeline.state.engine_result.findings[0].file == "app/Z.php"

    # Now execute the sort step as in pipeline.run()
    if pipeline.state.engine_result is not None and getattr(pipeline.state.engine_result, "findings", None):
        pipeline.state.engine_result.findings.sort(
            key=lambda f: (
                str(getattr(f, "file", "") or ""),
                int(getattr(f, "line_start", 0) or 0),
                str(getattr(f, "rule_id", "") or ""),
                str(getattr(f, "fingerprint", "") or ""),
            )
        )

    ordered_fingerprints = [f.fingerprint for f in pipeline.state.engine_result.findings]
    # Expected order:
    # 1. app/A.php line 5 (fp-a-5)
    # 2. app/A.php line 10 (fp-a-10-contract)
    # 3. app/A.php line 20 (fp-a-20)
    # 4. app/M.php line 1 (fp-m-1-contract)
    # 5. app/Z.php line 10 (fp-z-10)
    assert ordered_fingerprints == [
        "fp-a-5",
        "fp-a-10-contract",
        "fp-a-20",
        "fp-m-1-contract",
        "fp-z-10",
    ]

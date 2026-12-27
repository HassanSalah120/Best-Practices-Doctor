"""
Suppression Validation & Scan Integration Tests

Verifies that malformed expiration dates are rejected with ValueError,
and that saved .bpd-suppressions.json rules are properly applied during scans.
"""

from datetime import date, timedelta
from pathlib import Path

import pytest

from core.job_manager import CancellationToken, JobManager
from core.pipeline import ScanPipelineRequest, run_scan_pipeline
from core.suppression import SuppressionManager, SuppressionRule
from schemas.finding import Category, Finding, Severity


def test_malformed_expiration_date_rejected():
    """Malformed dates must raise ValueError instead of silently becoming permanent suppressions."""
    with pytest.raises(ValueError, match="Invalid suppression expiration date"):
        SuppressionRule.from_dict({
            "id": "suppress-bad-date",
            "rule_id": "test-rule",
            "until": "2026-99-99",
        })

    with pytest.raises(ValueError, match="Invalid suppression expiration date"):
        SuppressionRule.from_dict({
            "id": "suppress-bad-date-2",
            "rule_id": "test-rule",
            "until": "not-a-date",
        })


def test_valid_expiration_date_accepted():
    """Valid ISO date string is parsed successfully into a date object."""
    rule = SuppressionRule.from_dict({
        "id": "suppress-good-date",
        "rule_id": "test-rule",
        "until": "2026-12-31",
    })
    assert rule.until == date(2026, 12, 31)


@pytest.mark.asyncio
async def test_suppression_json_applied_during_scan(tmp_path: Path):
    """Findings matching .bpd-suppressions.json must be suppressed during a scan."""
    project_dir = tmp_path / "suppressed_project"
    project_dir.mkdir(parents=True)
    (project_dir / "composer.json").write_text('{"name": "test/suppress-sample", "require": {"php": "^8.2"}}', encoding="utf-8")

    src_dir = project_dir / "app" / "Http" / "Controllers"
    src_dir.mkdir(parents=True)
    # Write a controller that triggers a rule
    (src_dir / "BadController.php").write_text(
        "<?php\nnamespace App\\Http\\Controllers;\nclass BadController extends Controller {\n    public function show() { return env('APP_ENV'); }\n}\n",
        encoding="utf-8",
    )

    # 1. Run baseline scan without suppression
    request1 = ScanPipelineRequest(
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
    report1 = await run_scan_pipeline(
        request1,
        job_id="test-job-suppress-1",
        token=CancellationToken(),
        manager=JobManager(),
    )
    assert report1 is not None

    # Find the rule ID of any finding in BadController.php
    matching_findings = [f for f in report1.findings if "BadController.php" in f.file]
    if matching_findings:
        target_rule = matching_findings[0].rule_id
        # 2. Add suppression via SuppressionManager to .bpd-suppressions.json
        manager = SuppressionManager(project_dir)
        manager.add_suppression(
            rule_id=target_rule,
            file_pattern="*BadController.php*",
            reason="Testing suppression integration",
        )

        # 3. Rescan and verify the finding is now suppressed
        report2 = await run_scan_pipeline(
            request1,
            job_id="test-job-suppress-2",
            token=CancellationToken(),
            manager=JobManager(),
        )
        remaining = [f for f in report2.findings if f.rule_id == target_rule and "BadController.php" in f.file]
        assert len(remaining) == 0, f"Expected rule {target_rule} to be suppressed on rescan, but findings remained: {remaining}"

"""
Tests for exact finding identity and disambiguation in auto-fix API.
"""

from pathlib import Path
import pytest
from core.job_manager import job_manager
from schemas.finding import Category, Finding, Severity
from schemas.report import ScanReport


PHP_CONTENT = r"""<?php

namespace App\Services;

class PaymentService
{
    public function process($amount)
    {
        Log::debug("Processing payment");
        return $amount;
    }
}
"""


def _setup_test_project(tmp_path: Path, job_id: str = "job_autofix_test"):
    project = tmp_path / "project"
    project.mkdir(parents=True, exist_ok=True)
    file_dir = project / "app" / "Services"
    file_dir.mkdir(parents=True, exist_ok=True)
    target_file = file_dir / "PaymentService.php"
    target_file.write_text(PHP_CONTENT, encoding="utf-8")

    f1 = Finding(
        fingerprint="fp-log-exact",
        rule_id="no-log-debug-in-app",
        title="Log::debug in application code",
        description="Log::debug should not be used in production code",
        why_it_matters="Debug logs can expose sensitive information",
        suggested_fix="Use Log::info instead",
        category=Category.LARAVEL_BEST_PRACTICE,
        severity=Severity.LOW,
        file="app/Services/PaymentService.php",
        line_start=9,
        line_end=9,
    )
    f2 = Finding(
        fingerprint="fp-duplicate-line",
        rule_id="no-log-debug-in-app",
        title="Second finding on same line",
        description="Another finding on same line",
        why_it_matters="testing conflict",
        suggested_fix="Use Log::info",
        category=Category.LARAVEL_BEST_PRACTICE,
        severity=Severity.LOW,
        file="app/Services/PaymentService.php",
        line_start=9,
        line_end=9,
    )

    report = ScanReport(
        id=job_id,
        project_path=str(project),
        findings=[f1, f2],
    )
    job_manager._reports[job_id] = report
    return project, target_file


def test_autofix_mutating_requires_fingerprint(client, tmp_path):
    """Mutating fix (dry_run=False) must return 422 if fingerprint is omitted."""
    job_id = "job_mutate_nofp"
    _setup_test_project(tmp_path, job_id)

    response = client.post(
        f"/api/scan/{job_id}/fixes/app/Services/PaymentService.php/apply?line_start=9&dry_run=false"
    )
    assert response.status_code == 422
    assert "fingerprint is required" in response.text


def test_autofix_preview_ambiguous_line_returns_409(client, tmp_path):
    """Preview (dry_run=True) without fingerprint must return 409 if multiple findings share the line."""
    job_id = "job_preview_ambiguous"
    _setup_test_project(tmp_path, job_id)

    response = client.post(
        f"/api/scan/{job_id}/fixes/app/Services/PaymentService.php/apply?line_start=9&dry_run=true"
    )
    assert response.status_code == 409
    assert "Multiple findings match line 9" in response.text
    assert "exact fingerprint is required" in response.text


def test_autofix_exact_preview_and_mutation_with_fingerprint(client, tmp_path):
    """With fingerprint, both preview and mutating fix succeed unambiguously."""
    job_id = "job_exact_fp"
    _, target_file = _setup_test_project(tmp_path, job_id)

    # 1. Preview with fingerprint
    preview_res = client.post(
        f"/api/scan/{job_id}/fixes/app/Services/PaymentService.php/apply?fingerprint=fp-log-exact&dry_run=true"
    )
    assert preview_res.status_code == 200, preview_res.text
    preview_data = preview_res.json()
    assert preview_data["status"] == "preview"
    assert "Log::info(" in preview_data["fixed_code"]
    # Verify file was NOT modified in preview
    assert "Log::debug(" in target_file.read_text(encoding="utf-8")

    # 2. Mutating apply with fingerprint
    apply_res = client.post(
        f"/api/scan/{job_id}/fixes/app/Services/PaymentService.php/apply?fingerprint=fp-log-exact&dry_run=false"
    )
    assert apply_res.status_code == 200, apply_res.text
    apply_data = apply_res.json()
    assert apply_data["status"] == "applied"

    # Verify file was modified
    new_content = target_file.read_text(encoding="utf-8")
    assert "Log::info(" in new_content
    assert "Log::debug(" not in new_content

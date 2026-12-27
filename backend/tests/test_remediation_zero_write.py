from __future__ import annotations

from pathlib import Path
import pytest
from starlette.testclient import TestClient

from api.remediation_routes import remediation_router, CreateRemediationRunRequest
from config import settings
from core.job_manager import job_manager
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.report import ScanReport, QualityScores
from fastapi import FastAPI


def test_remediation_create_run_produces_zero_project_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Creating a remediation run must NOT write .bpdoctor/remediation-runs to the project."""
    # Set app data dir to a separate directory
    app_data = tmp_path / "app_data"
    app_data.mkdir()
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(app_data))
    monkeypatch.setattr(settings, "app_data_dir", app_data)

    # Target project directory
    project_dir = tmp_path / "target_project"
    project_dir.mkdir()
    (project_dir / "composer.json").write_text("{}", encoding="utf-8")
    app_php = project_dir / "app.php"
    app_php.write_text("<?php echo 'hello';\n", encoding="utf-8")

    # Record initial filesystem state of project_dir
    initial_files = sorted(str(p.relative_to(project_dir)) for p in project_dir.rglob("*"))

    # Register a completed scan report in job_manager
    job_id = "remediation_job_123"
    finding = Finding(
        rule_id="env-outside-config",
        file="app.php",
        line_start=1,
        title="Env used outside config",
        description="Avoid env()",
        why_it_matters="Caching",
        suggested_fix="Use config()",
        category=Category.LARAVEL_BEST_PRACTICE,
        severity=Severity.HIGH,
        classification=FindingClassification.DEFECT,
        fingerprint="fp_env_123",
    )
    report = ScanReport(
        id=job_id,
        project_path=str(project_dir),
        findings=[finding],
        scores=QualityScores(overall=85.0),
    )
    job_manager._reports[job_id] = report

    app = FastAPI()
    app.include_router(remediation_router, prefix="/api")
    client = TestClient(app)

    res = client.post(
        f"/api/scan/{job_id}/remediation-runs",
        json={"selected_fingerprints": ["fp_env_123"], "label": "test run"},
    )
    assert res.status_code == 201, res.text
    data = res.json()
    assert data["status"] == "draft"
    assert "fp_env_123" in data["selected_fingerprints"]

    # Verify target project directory was completely untouched
    final_files = sorted(str(p.relative_to(project_dir)) for p in project_dir.rglob("*"))
    assert initial_files == final_files, f"Files changed in project: set difference={set(final_files) - set(initial_files)}"
    assert not (project_dir / ".bpdoctor").exists()

    # Verify run artifacts were stored inside app_data
    remediation_app_dir = app_data / "remediation_runs"
    assert remediation_app_dir.exists()
    assert len(list(remediation_app_dir.rglob("*.json"))) >= 1

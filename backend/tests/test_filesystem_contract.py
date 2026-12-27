"""Filesystem contract tests for scanning, preview, explicit export, and cleanup.

Verifies:
- W2.6: Canonical .bpdoctor/agent/ pack written by default on explicit export.
- W2.7: Opt-in adapters (Cursor, Windsurf, Claude, Copilot, Hermes, Codex, root markdown).
- W2.8 & W2.9: Legacy file cleanup (dry-run and live) preserving user-authored text.
- W2.13: Filesystem contract for scan, preview, export, and write.
- S5.1: Automatic authentication requirement on non-loopback bindings.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from config import settings
from core.agent_rules import (
    MANAGED_END,
    MANAGED_START,
    AgentRulesGenerator,
    cleanup_legacy_agent_files,
)
from core.job_manager import CancellationToken, JobManager
from core.pipeline import ScanPipelineRequest, run_scan_pipeline
from main import app
from schemas.finding import Category, Finding, Severity
from schemas.project_type import ProjectInfo, ProjectType
from schemas.report import ScanReport


def _create_fixture_project(root: Path) -> None:
    """Create a realistic minimal Laravel project."""
    (root / "app" / "Http" / "Controllers").mkdir(parents=True, exist_ok=True)
    (root / "routes").mkdir(parents=True, exist_ok=True)
    (root / "config").mkdir(parents=True, exist_ok=True)

    (root / "routes" / "web.php").write_text(
        "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/', function () { return view('welcome'); });\n",
        encoding="utf-8",
    )
    (root / "app" / "Http" / "Controllers" / "TestController.php").write_text(
        "<?php\nnamespace App\\Http\\Controllers;\nclass TestController {}\n",
        encoding="utf-8",
    )
    (root / "config" / "app.php").write_text(
        "<?php\nreturn ['name' => 'TestApp'];\n",
        encoding="utf-8",
    )
    (root / "composer.json").write_text(
        json.dumps({"name": "test/app", "require": {"php": "^8.2", "laravel/framework": "^11.0"}}),
        encoding="utf-8",
    )


def _minimal_report(project_root: Path) -> ScanReport:
    return ScanReport(
        id="scan-contract-test",
        project_path=str(project_root),
        project_info=ProjectInfo(project_type=ProjectType.LARAVEL_INERTIA_REACT, features=["laravel", "inertia", "react"]),
        findings=[
            Finding(
                rule_id="env-usage",
                file="app/Http/Controllers/TestController.php",
                line_start=3,
                line_end=3,
                title="Direct env usage in controller",
                description="Use config() helper instead of env().",
                why_it_matters="Direct env usage bypasses config caching.",
                category=Category.ARCHITECTURE,
                severity=Severity.HIGH,
                suggested_fix="Replace env() with config('app.env').",
            ),
        ],
    )


def _collect_tree_snapshot(root: Path) -> dict[str, str]:
    """Collect relative paths and file sizes for a directory tree."""
    snapshot: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = str(p.relative_to(root)).replace("\\", "/")
            snapshot[rel] = p.read_text(encoding="utf-8", errors="ignore")
    return snapshot


@pytest.mark.asyncio
async def test_normal_scan_and_preview_produce_zero_target_writes(tmp_path: Path, monkeypatch) -> None:
    """Normal scan and agent-rule preview must never write to target project (W2.13)."""
    project_root = tmp_path / "target_project"
    project_root.mkdir(parents=True)
    _create_fixture_project(project_root)

    app_data = tmp_path / "app_data"
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(app_data))
    monkeypatch.setattr(settings, "app_data_dir", app_data)

    before_snapshot = _collect_tree_snapshot(project_root)

    # 1. Run scan
    request = ScanPipelineRequest(
        project_path=str(project_root),
        ruleset_path=None,
        baseline_profile=None,
        differential_mode=False,
        changed_files=None,
        pr_mode=False,
        pr_gate_preset=None,
        selected_rules=None,
        project_context_overrides=None,
    )
    report = await run_scan_pipeline(
        request,
        job_id="test-job-contract",
        token=CancellationToken(),
        manager=JobManager(),
    )
    assert report is not None

    after_scan_snapshot = _collect_tree_snapshot(project_root)
    assert before_snapshot == after_scan_snapshot, "Scan modified files in scanned project directory!"

    # 2. Run agent rules preview
    generator = AgentRulesGenerator()
    preview = generator.preview(report)
    assert preview is not None
    assert len(preview["files"]) > 0

    after_preview_snapshot = _collect_tree_snapshot(project_root)
    assert before_snapshot == after_preview_snapshot, "Preview modified files in scanned project directory!"


def test_default_export_writes_only_canonical_pack(tmp_path: Path) -> None:
    """Default write creates ONLY .bpdoctor/agent/ pack and leaves adapters untouched (W2.6, W2.7)."""
    project_root = tmp_path / "target_project"
    project_root.mkdir(parents=True)
    _create_fixture_project(project_root)

    report = _minimal_report(project_root)
    generator = AgentRulesGenerator()

    result = generator.write(report)
    assert result["write_status"] == "written"

    # Canonical files MUST exist
    assert (project_root / ".bpdoctor" / "agent" / "RULES.md").exists()
    assert (project_root / ".bpdoctor" / "agent" / "SKILL.md").exists()
    assert (project_root / ".bpdoctor" / "agent" / "RULE_CATALOG.md").exists()
    assert (project_root / ".bpdoctor" / "agent" / "manifest.json").exists()
    assert (project_root / ".bpdoctor" / "effective-policy.json").exists()
    assert (project_root / ".bpdoctor" / "guard.json").exists()

    # Third-party adapters MUST NOT exist by default (W2.7)
    assert not (project_root / "AGENTS.md").exists()
    assert not (project_root / "RULES.md").exists()
    assert not (project_root / "SKILLS.md").exists()
    assert not (project_root / "CLAUDE.md").exists()
    assert not (project_root / ".hermes.md").exists()
    assert not (project_root / ".windsurfrules").exists()
    assert not (project_root / ".cursor").exists()
    assert not (project_root / ".windsurf").exists()
    assert not (project_root / ".agents").exists()
    assert not (project_root / ".github").exists()


def test_opt_in_adapter_writes_only_selected_adapters(tmp_path: Path) -> None:
    """Explicit opt-in writes only the requested adapter files alongside canonical (W2.7)."""
    project_root = tmp_path / "target_project"
    project_root.mkdir(parents=True)
    _create_fixture_project(project_root)

    report = _minimal_report(project_root)
    generator = AgentRulesGenerator()

    # Opt into cursor adapter only
    result = generator.write(report, adapters=["cursor"])
    assert result["write_status"] == "written"

    # Canonical exists
    assert (project_root / ".bpdoctor" / "agent" / "RULES.md").exists()
    # Requested adapter exists
    assert (project_root / ".cursor" / "rules" / "bpd-project-rules.mdc").exists()

    # Non-requested adapters DO NOT exist
    assert not (project_root / "AGENTS.md").exists()
    assert not (project_root / "RULES.md").exists()
    assert not (project_root / "SKILLS.md").exists()
    assert not (project_root / "CLAUDE.md").exists()
    assert not (project_root / ".windsurf").exists()


def test_cleanup_dry_run_and_real_execution(tmp_path: Path) -> None:
    """Dry-run cleanup modifies zero files; real cleanup strips BPD markers and preserves user text (W2.8, W2.9)."""
    project_root = tmp_path / "legacy_project"
    project_root.mkdir(parents=True)

    # 1. 100% BPD-managed file
    bpd_only_rules = project_root / "RULES.md"
    bpd_only_rules.write_text(
        f"{MANAGED_START}\n# BPD Rules\n- Some rule\n{MANAGED_END}\n",
        encoding="utf-8",
    )

    # 2. File with user content + BPD markers
    mixed_agents = project_root / "AGENTS.md"
    user_header = "# Custom Team Guidelines\n\nAlways write tests before PR.\n"
    mixed_agents.write_text(
        f"{user_header}\n{MANAGED_START}\n# BPD Guardrails\n{MANAGED_END}\n",
        encoding="utf-8",
    )

    # 3. Dedicated BPD-owned file in legacy path
    cursor_rule = project_root / ".cursor" / "rules" / "bpd-project-rules.mdc"
    cursor_rule.parent.mkdir(parents=True)
    cursor_rule.write_text("--- description: bpd ---\n", encoding="utf-8")

    # 4. User-only file without markers
    user_readme = project_root / "README.md"
    user_readme.write_text("# My Project\n", encoding="utf-8")

    # A. DRY RUN
    dry_report = cleanup_legacy_agent_files(project_root, dry_run=True)
    assert dry_report["dry_run"] is True
    cleaned_actions = {item["path"]: item["action"] for item in dry_report["cleaned"]}
    assert cleaned_actions.get("RULES.md") == "delete"
    assert cleaned_actions.get("AGENTS.md") == "strip_markers"
    assert cleaned_actions.get(".cursor/rules/bpd-project-rules.mdc") == "delete"

    # All files must remain intact during dry-run
    assert bpd_only_rules.exists()
    assert mixed_agents.exists()
    assert cursor_rule.exists()
    assert user_readme.exists()

    # B. REAL CLEANUP
    real_report = cleanup_legacy_agent_files(project_root, dry_run=False)
    assert real_report["dry_run"] is False

    # Entirely BPD-owned files are deleted
    assert not bpd_only_rules.exists()
    assert not cursor_rule.exists()

    # User-content file has markers stripped and user content preserved intact
    assert mixed_agents.exists()
    agents_content = mixed_agents.read_text(encoding="utf-8")
    assert "Custom Team Guidelines" in agents_content
    assert "Always write tests before PR." in agents_content
    assert MANAGED_START not in agents_content
    assert MANAGED_END not in agents_content

    # User file untouched
    assert user_readme.exists()
    assert user_readme.read_text(encoding="utf-8") == "# My Project\n"


def test_non_loopback_binding_requires_auth(monkeypatch) -> None:
    """Non-loopback binding automatically requires authentication (S5.1)."""
    client = TestClient(app)

    # 1. Public health endpoint succeeds regardless of host/auth
    resp_health = client.get("/api/health")
    assert resp_health.status_code == 200

    # 2. Loopback with require_auth=False -> Public access permitted for local dev
    monkeypatch.setattr(settings, "host", "127.0.0.1")
    monkeypatch.setattr(settings, "require_auth", False)
    resp_loopback = client.get("/api/ai/status")
    assert resp_loopback.status_code == 200

    # 3. Non-loopback host (e.g. 0.0.0.0) -> Auth automatically required even if require_auth was False!
    monkeypatch.setattr(settings, "host", "0.0.0.0")
    monkeypatch.setattr(settings, "require_auth", False)
    monkeypatch.setenv("APP_AUTH_TOKEN", "secret-test-token")

    # Unauthenticated request fails with 401
    resp_unauth = client.get("/api/ai/status")
    assert resp_unauth.status_code == 401

    # Authenticated request succeeds
    resp_auth = client.get("/api/ai/status", headers={"Authorization": "Bearer secret-test-token"})
    assert resp_auth.status_code == 200

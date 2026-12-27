"""Tests for stage cache hygiene, project inventory exclusion, and storage bounds."""

from __future__ import annotations

import os
from pathlib import Path

from core.pipeline.stage_cache import StageCacheManager
from core.project_inventory import DEFAULT_SKIPPED_DIR_NAMES, discover_project_files
from core.remediation.storage import canonical_root, prune_remediation_runs


def test_inventory_skips_bpdoctor_and_agents_dirs(tmp_path: Path):
    """Verify discover_project_files never indexes .bpdoctor or .agents folders."""
    assert ".bpdoctor" in DEFAULT_SKIPPED_DIR_NAMES
    assert ".agents" in DEFAULT_SKIPPED_DIR_NAMES

    project = tmp_path / "project"
    project.mkdir(parents=True)
    (project / "app.php").write_text("<?php\n", encoding="utf-8")

    # Create internal/generated BPD directories
    bpd_dir = project / ".bpdoctor" / "agent"
    bpd_dir.mkdir(parents=True)
    (bpd_dir / "RULES.md").write_text("# Rules\n", encoding="utf-8")

    agents_dir = project / ".agents" / "skills"
    agents_dir.mkdir(parents=True)
    (agents_dir / "skill.md").write_text("# Skill\n", encoding="utf-8")

    discovered = discover_project_files(project)
    assert "app.php" in discovered
    assert not any(".bpdoctor" in path for path in discovered)
    assert not any(".agents" in path for path in discovered)


def test_stage_cache_manifest_ignores_markdown_and_powershell_edits(tmp_path: Path):
    """Verify that editing documentation (.md) or script (.ps1) files does not invalidate stage cache."""
    project = tmp_path / "project"
    project.mkdir(parents=True)
    (project / "routes.php").write_text("<?php Route::get('/', fn() => 'ok');\n", encoding="utf-8")
    readme = project / "README.md"
    readme.write_text("# Initial Readme\n", encoding="utf-8")
    script = project / "tool.ps1"
    script.write_text("Write-Host 'hi'\n", encoding="utf-8")

    manager1 = StageCacheManager(str(project))
    hash1 = manager1.compute_manifest_hash()

    # Modify markdown and powershell
    readme.write_text("# Updated Documentation with completely different size and text\n\nExtra lines.\n", encoding="utf-8")
    script.write_text("Write-Host 'new script contents'\n", encoding="utf-8")

    manager2 = StageCacheManager(str(project))
    hash2 = manager2.compute_manifest_hash()

    # Manifest hash must remain identical because .md and .ps1 are excluded from cache invalidation
    assert hash1 == hash2

    # But modifying an analyzer-relevant file (.php) MUST change the hash
    (project / "routes.php").write_text("<?php Route::post('/submit', fn() => 'post');\n", encoding="utf-8")
    manager3 = StageCacheManager(str(project))
    hash3 = manager3.compute_manifest_hash()
    assert hash3 != hash1


def test_prune_remediation_runs(tmp_path: Path, monkeypatch):
    """Verify that old remediation runs are pruned when exceeding the retention limit."""
    from config import settings

    mock_app_data = tmp_path / "app_data"
    monkeypatch.setattr(settings, "app_data_dir", mock_app_data)
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(mock_app_data))

    project_hash = "proj123"
    proj_dir = mock_app_data / "remediation_runs" / project_hash
    proj_dir.mkdir(parents=True)

    # Create 10 mock run directories with ascending timestamps
    for i in range(10):
        run_dir = proj_dir / f"run-{i:03d}"
        run_dir.mkdir()
        (run_dir / "ledger.jsonl").write_text(f'{{"index": {i}}}\n', encoding="utf-8")
        # Ensure distinct mtime
        os.utime(run_dir, (1000 + i * 10, 1000 + i * 10))

    assert len(list(proj_dir.iterdir())) == 10

    # Prune keeping only latest 3 runs
    pruned = prune_remediation_runs(project_hash=project_hash, max_runs_per_project=3)
    assert pruned == 7

    remaining = sorted(p.name for p in proj_dir.iterdir())
    assert len(remaining) == 3
    assert remaining == ["run-007", "run-008", "run-009"]

"""
Filesystem Zero-Write Contract Test

Verifies that normal scans leave the target project 100% unmodified,
even when BPD_DISABLE_AGENT_RULES_AUTO_WRITE is NOT set.
"""

import hashlib
import os
from pathlib import Path

import pytest

from core.job_manager import CancellationToken, JobManager
from core.pipeline import ScanPipelineRequest, run_scan_pipeline


def _snapshot_directory(root: Path) -> dict[str, dict[str, object]]:
    """Capture relative paths, sizes, hashes, and mtimes for all files in directory."""
    snapshot: dict[str, dict[str, object]] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = str(path.relative_to(root)).replace("\\", "/")
            data = path.read_bytes()
            snapshot[rel] = {
                "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
                "mtime_ns": path.stat().st_mtime_ns,
            }
    return snapshot


@pytest.mark.asyncio
async def test_normal_scan_produces_zero_project_writes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """A full scan must not create, modify, or delete any files in the scanned project."""
    # Explicitly clear the env var that conftest or environments might set
    monkeypatch.delenv("BPD_DISABLE_AGENT_RULES_AUTO_WRITE", raising=False)

    # Set up a realistic fixture project
    project_dir = tmp_path / "sample_project"
    project_dir.mkdir(parents=True)
    (project_dir / "composer.json").write_text('{"name": "test/sample", "require": {"php": "^8.2"}}', encoding="utf-8")
    (project_dir / "package.json").write_text('{"name": "sample", "dependencies": {"react": "^18.0"}}', encoding="utf-8")

    src_dir = project_dir / "app" / "Http" / "Controllers"
    src_dir.mkdir(parents=True)
    (src_dir / "UserController.php").write_text(
        "<?php\nnamespace App\\Http\\Controllers;\nclass UserController extends Controller {\n    public function index() { return response()->json([]); }\n}\n",
        encoding="utf-8",
    )

    # Capture filesystem snapshot before scan
    before = _snapshot_directory(project_dir)
    assert len(before) == 3

    # Run full scan pipeline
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
    report = await run_scan_pipeline(
        request,
        job_id="test-job-zero-write",
        token=CancellationToken(),
        manager=JobManager(),
    )
    assert report is not None

    # Capture filesystem snapshot after scan
    after = _snapshot_directory(project_dir)

    # Compare snapshots
    added_files = set(after.keys()) - set(before.keys())
    removed_files = set(before.keys()) - set(after.keys())

    assert not added_files, f"Scan created unexpected files in target project: {added_files}"
    assert not removed_files, f"Scan removed files in target project: {removed_files}"

    for rel, before_meta in before.items():
        after_meta = after[rel]
        assert before_meta["size"] == after_meta["size"], f"File size changed for {rel}"
        assert before_meta["sha256"] == after_meta["sha256"], f"File content changed for {rel}"
        assert before_meta["mtime_ns"] == after_meta["mtime_ns"], f"File mtime changed for {rel}"

    # Also verify no .bpdoctor directory was created in the project root
    assert not (project_dir / ".bpdoctor").exists(), ".bpdoctor directory was created in project root"

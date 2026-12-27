"""
Tests for project isolation and deduplication in false positive feedback store.
"""

from pathlib import Path
import pytest

from core.fp_feedback import FeedbackStore
from core.job_manager import job_manager
from schemas.finding import Category, Finding, Severity
from schemas.report import ScanReport


def test_feedback_store_project_isolation(tmp_path: Path):
    """Feedback stored for Project A is isolated from Project B."""
    store = FeedbackStore(path=tmp_path / "feedback_a.json")

    # Record feedback for project A
    store.record(
        fingerprint="fp-101",
        rule_id="env-outside-config",
        project_hash="proj_alpha",
        feedback_type="false_positive",
    )
    store.record(
        fingerprint="fp-102",
        rule_id="no-raw-sql",
        project_hash="proj_alpha",
        feedback_type="not_actionable",
    )

    # Record feedback for project B
    store.record(
        fingerprint="fp-101",  # same fingerprint, different project
        rule_id="env-outside-config",
        project_hash="proj_beta",
        feedback_type="false_positive",
    )

    # Summary for Project Alpha
    summary_a = store.summary(project_hash="proj_alpha")
    assert summary_a["env-outside-config"]["false_positive"] == 1
    assert summary_a["no-raw-sql"]["not_actionable"] == 1

    # Summary for Project Beta
    summary_b = store.summary(project_hash="proj_beta")
    assert summary_b["env-outside-config"]["false_positive"] == 1
    assert "no-raw-sql" not in summary_b

    # Summary for Project Gamma (no feedback)
    summary_c = store.summary(project_hash="proj_gamma")
    assert summary_c == {}

    # Global summary without filter returns aggregate
    summary_global = store.summary()
    assert summary_global["env-outside-config"]["false_positive"] == 2
    assert summary_global["no-raw-sql"]["not_actionable"] == 1


def test_feedback_store_deduplication(tmp_path: Path):
    """Updating feedback for the same (project_hash, fingerprint, rule_id) replaces the entry."""
    store = FeedbackStore(path=tmp_path / "feedback_b.json")

    store.record(
        fingerprint="fp-dup",
        rule_id="env-outside-config",
        project_hash="proj_test",
        feedback_type="false_positive",
    )
    # Update same finding to not_actionable
    store.record(
        fingerprint="fp-dup",
        rule_id="env-outside-config",
        project_hash="proj_test",
        feedback_type="not_actionable",
    )

    summary = store.summary(project_hash="proj_test")
    assert summary["env-outside-config"]["false_positive"] == 0
    assert summary["env-outside-config"]["not_actionable"] == 1


def test_feedback_api_routes(client, tmp_path: Path):
    """Feedback endpoints accept job_id and record project-scoped feedback."""
    from core.hashing import fast_hash_hex

    project = tmp_path / "my_project"
    project.mkdir()

    job_id = "job_fp_api_test"
    finding = Finding(
        fingerprint="fp-api-1",
        rule_id="env-outside-config",
        title="env() test",
        category=Category.LARAVEL_BEST_PRACTICE,
        severity=Severity.LOW,
        file="app/test.php",
        line_start=1,
        description="test",
        why_it_matters="test",
        suggested_fix="test",
    )
    report = ScanReport(id=job_id, project_path=str(project), findings=[finding])
    job_manager._reports[job_id] = report

    # 1. Post via /scan/{job_id}/findings/{fingerprint}/feedback
    res = client.post(
        f"/api/scan/{job_id}/findings/fp-api-1/feedback",
        json={"feedback_type": "false_positive"},
    )
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["status"] == "recorded"

    # 2. Verify summary filtered by project_hash
    p_hash = fast_hash_hex(str(project.resolve()), length=16)
    sum_res = client.get(f"/api/feedback/summary?project_hash={p_hash}")
    assert sum_res.status_code == 200
    sum_data = sum_res.json()
    assert sum_data["by_rule"]["env-outside-config"]["false_positive"] >= 1

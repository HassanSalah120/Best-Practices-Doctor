from __future__ import annotations

import json
from pathlib import Path
import pytest

from core.app_settings import get_active_ruleset_profile, set_active_ruleset_profile
from core.pipeline.models import ScanPipelineContext, ScanPipelineRequest
from core.pipeline.stages.build_facts import BuildFactsStage
from core.ruleset import Ruleset


def test_ruleset_load_default_explicit_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(tmp_path))

    # Global setting is balanced
    set_active_ruleset_profile("balanced")
    assert get_active_ruleset_profile() == "balanced"

    # Explicit profile parameter overrides global setting without mutating it
    rs_startup = Ruleset.load_default(profile="startup")
    assert rs_startup.name == "startup"
    assert get_active_ruleset_profile() == "balanced"

    rs_strict = Ruleset.load_default(profile="strict")
    assert rs_strict.name == "strict"
    assert get_active_ruleset_profile() == "balanced"


def test_scan_pipeline_stage_respects_explicit_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(tmp_path))

    # Set global to balanced
    set_active_ruleset_profile("balanced")

    stage = BuildFactsStage()

    # Request with profile="strict"
    req_strict = ScanPipelineRequest(
        project_path=str(tmp_path),
        ruleset_path=None,
        baseline_profile=None,
        differential_mode=False,
        changed_files=None,
        pr_mode=False,
        pr_gate_preset=None,
        selected_rules=None,
        project_context_overrides=None,
        profile="strict",
    )
    from core.job_manager import CancellationToken, JobManager
    import asyncio
    context = ScanPipelineContext(
        request=req_strict,
        job_id="test_job",
        token=CancellationToken(),
        manager=JobManager(),
        loop=asyncio.new_event_loop(),
    )

    rs = stage._resolve_ruleset(context)
    assert rs.name == "strict"
    # Verify global setting was untouched
    assert get_active_ruleset_profile() == "balanced"

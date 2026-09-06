from __future__ import annotations

import json
from pathlib import Path

import pytest

from core.guard import _load_guard_contract, _pre_tool_decision


def test_pre_tool_hook_blocks_agent_baseline_acceptance():
    allowed, reason = _pre_tool_decision(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "bpdoctor guard --accept"},
        },
    )
    assert not allowed
    assert "deliberate user action" in reason


def test_pre_tool_hook_allows_reading_policy():
    allowed, reason = _pre_tool_decision(
        {
            "tool_name": "Bash",
            "tool_input": {"command": "git diff .bpdoctor/effective-policy.json"},
        },
    )
    assert allowed
    assert reason == ""


@pytest.mark.parametrize(
    ("tool_name", "tool_input"),
    [
        ("Write", {"file_path": ".bpdoctor/effective-policy.json", "content": "{}"}),
        ("Edit", {"file_path": ".bpdoctor/effective-ruleset.json", "new_string": "{}"}),
        (
            "apply_patch",
            {
                "patch": "*** Update File: .codex/hooks.json\n- old\n+ disabled",
            },
        ),
    ],
)
def test_pre_tool_hook_blocks_direct_edits_to_control_files(tool_name, tool_input):
    allowed, reason = _pre_tool_decision({"tool_name": tool_name, "tool_input": tool_input})

    assert not allowed
    assert "protected BPD control files" in reason


def test_guard_loads_portable_scan_contract(tmp_path: Path):
    ruleset = tmp_path / ".bpdoctor" / "effective-ruleset.json"
    ruleset.parent.mkdir(parents=True)
    ruleset.write_text('{"schema_version": 1}', encoding="utf-8")
    (tmp_path / ".bpdoctor" / "effective-policy.json").write_text(
        json.dumps(
            {
                "profile": "strict",
                "portable_ruleset_path": ".bpdoctor/effective-ruleset.json",
                "scan_request": {
                    "selected_rules": ["unsafe-csp-policy", "missing-csrf-protection"],
                    "project_context_overrides": {"capabilities": {"multi_tenant": {"enabled": True}}},
                },
                "gate": {"preset": "strict"},
            },
        ),
        encoding="utf-8",
    )

    contract = _load_guard_contract(tmp_path, None)

    assert contract["profile"] == "strict"
    assert contract["ruleset_path"] == str(ruleset)
    assert contract["selected_rules"] == ["missing-csrf-protection", "unsafe-csp-policy"]
    assert contract["project_context_overrides"]["capabilities"]["multi_tenant"]["enabled"] is True
    assert contract["pr_gate_preset"] == "strict"


def test_guard_rejects_ruleset_path_outside_project(tmp_path: Path):
    policy_dir = tmp_path / ".bpdoctor"
    policy_dir.mkdir()
    (policy_dir / "effective-policy.json").write_text(
        json.dumps({"portable_ruleset_path": "../../outside.json"}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="escapes the project root"):
        _load_guard_contract(tmp_path, None)

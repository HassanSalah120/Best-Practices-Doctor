"""Headless regression guard for Codex hooks, Git hooks, and CI."""

from __future__ import annotations

import argparse
import asyncio
import fnmatch
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from core.baseline import (
    accepted_baseline_path,
    compare_baseline_snapshot_file,
    save_accepted_baseline,
)
from core.job_manager import JobManager
from core.pipeline import ScanPipelineRequest, run_scan_pipeline
from core.pr_gate import evaluate_pr_gate


_FULL_IMPACT_PATTERNS = (
    "composer.json",
    "composer.lock",
    "package.json",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lock",
    "bun.lockb",
    "routes/*",
    "bootstrap/*",
    "config/*",
    "app/providers/*",
    "app/http/kernel.php",
    "app/exceptions/*",
    ".env",
    ".env.*",
    "artisan",
    "tailwind.config.*",
    "postcss.config.*",
    "vite.config.*",
    "webpack.mix.*",
    "tsconfig*.json",
    "jsconfig*.json",
    "phpunit.xml*",
    "pest.php",
    "phpstan*.neon*",
    "psalm*.xml",
    "rector*.php",
    "dockerfile*",
    "docker-compose*.yml",
    "docker-compose*.yaml",
)
_PROTECTED_AGENT_PATHS = (
    ".bpdoctor/accepted-baseline.json",
    ".bpdoctor/effective-policy.json",
    ".bpdoctor/effective-ruleset.json",
    ".bpdoctor/guard.json",
    ".bpdoctor/agent/manifest.json",
    ".agents/skills/bpdoctor-remediation/",
    ".codex/hooks.json",
)


def _changed_files(root: Path) -> list[str]:
    rows: set[str] = set()
    commands = [
        ["git", "-C", str(root), "diff", "--name-only", "HEAD"],
        ["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"],
    ]
    for command in commands:
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
        except Exception:
            continue
        if result.returncode == 0:
            rows.update(line.strip().replace("\\", "/") for line in result.stdout.splitlines() if line.strip())
    return sorted(rows)


def _git_project_root(cwd: Path) -> Path:
    """Resolve the repository root for hooks launched from nested directories."""
    try:
        result = subprocess.run(
            ["git", "-C", str(cwd), "rev-parse", "--show-toplevel"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except Exception as exc:
        raise ValueError(f"Could not resolve Git project root from {cwd}: {exc}") from exc
    candidate = Path(result.stdout.strip()).expanduser().resolve() if result.returncode == 0 else None
    if not candidate or not candidate.is_dir():
        detail = (result.stderr or result.stdout or "not a Git repository").strip()
        raise ValueError(f"Could not resolve Git project root from {cwd}: {detail}")
    return candidate


def _impact_scope(changed: list[str]) -> tuple[list[str] | None, str]:
    """Expand architecture-sensitive edits to a full applicable scan.

    A route, manifest, provider, config, or build-tool edit can change which
    rules are applicable or which files are related.  Passing ``None`` asks
    the pipeline for a full scan; ordinary source edits keep the faster
    differential path.
    """

    normalized = [str(path or "").replace("\\", "/").lstrip("./").lower() for path in changed]
    for path in normalized:
        if any(fnmatch.fnmatch(path, pattern) for pattern in _FULL_IMPACT_PATTERNS):
            return None, "full-project"
    return changed, "changed-and-related"


def _load_guard_contract(root: Path, requested_profile: str | None) -> dict[str, Any]:
    """Load the portable scan contract generated for this project."""

    contract: dict[str, Any] = {
        "profile": str(requested_profile or "balanced").strip() or "balanced",
        "ruleset_path": None,
        "selected_rules": None,
        "project_context_overrides": None,
        "pr_gate_preset": "balanced",
    }
    policy_path = root / ".bpdoctor" / "effective-policy.json"
    if not policy_path.exists():
        return contract
    try:
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"BPD effective policy is invalid: {exc}") from exc
    if not isinstance(policy, dict):
        raise ValueError("BPD effective policy must be a JSON object.")

    policy_profile = str(policy.get("profile") or "").strip()
    if not requested_profile and policy_profile:
        contract["profile"] = policy_profile

    portable_path = str(policy.get("portable_ruleset_path") or "").strip()
    if portable_path:
        candidate = (root / portable_path).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise ValueError("BPD effective ruleset path escapes the project root.") from exc
        if not candidate.is_file():
            raise ValueError(f"BPD effective ruleset is missing: {candidate}")
        contract["ruleset_path"] = str(candidate)

    scan_request = policy.get("scan_request")
    if isinstance(scan_request, dict):
        selected = scan_request.get("selected_rules")
        if selected is not None:
            if not isinstance(selected, list) or not all(isinstance(item, str) and item.strip() for item in selected):
                raise ValueError("BPD effective policy selected_rules must be a list of rule IDs or null.")
            contract["selected_rules"] = sorted(set(selected))
        overrides = scan_request.get("project_context_overrides")
        if overrides is not None:
            if not isinstance(overrides, dict):
                raise ValueError("BPD effective policy project_context_overrides must be an object.")
            contract["project_context_overrides"] = dict(overrides)

    gate = policy.get("gate")
    if isinstance(gate, dict) and str(gate.get("preset") or "").strip():
        contract["pr_gate_preset"] = str(gate["preset"]).strip()
    return contract


async def _scan(
    root: Path,
    profile: str,
    changed: list[str] | None,
    *,
    ruleset_path: str | None = None,
    selected_rules: list[str] | None = None,
    project_context_overrides: dict[str, object] | None = None,
    pr_gate_preset: str = "balanced",
):
    manager = JobManager()
    job_id, token = manager.create_job(str(root))
    request = ScanPipelineRequest(
        project_path=str(root),
        ruleset_path=ruleset_path,
        baseline_profile=profile,
        differential_mode=bool(changed),
        changed_files=changed,
        pr_mode=True,
        pr_gate_preset=pr_gate_preset,
        selected_rules=selected_rules,
        project_context_overrides=project_context_overrides,
        runtime_contract_mode="off",
        runtime_route_scope="all",
        runtime_base_url=None,
        runtime_allow_mutating_probes=False,
        runtime_manual_routes=None,
    )
    return await run_scan_pipeline(request, job_id=job_id, token=token, manager=manager)


def _finding_payload(finding: Any) -> dict[str, Any]:
    return {
        "fingerprint": str(getattr(finding, "fingerprint", "") or ""),
        "rule_id": str(getattr(finding, "rule_id", "") or ""),
        "severity": str(getattr(getattr(finding, "severity", ""), "value", getattr(finding, "severity", "")) or ""),
        "confidence": float(getattr(finding, "confidence", 0.0) or 0.0),
        "file": str(getattr(finding, "file", "") or ""),
        "line": int(getattr(finding, "line_start", getattr(finding, "line", 0)) or 0),
        "title": str(getattr(finding, "title", "") or ""),
    }


def _emit_hook(*, passed: bool, reason: str, findings: list[dict[str, Any]], retry_active: bool) -> int:
    finding_text = "; ".join(
        f"{row.get('rule_id', 'unknown')} at {row.get('file', '')}:{row.get('line', 0)}"
        for row in findings[:8]
    )
    detailed_reason = f"{reason} Findings: {finding_text}" if finding_text else reason
    if passed:
        payload = {
            "continue": True,
            "systemMessage": detailed_reason,
        }
        print(json.dumps(payload, ensure_ascii=True))
        return 0
    if retry_active:
        payload = {
            "continue": True,
            "systemMessage": (
                "BPD still reports unresolved blocking findings after the allowed "
                f"Codex retry. Review them before merging. {detailed_reason}"
            ),
        }
        print(json.dumps(payload, ensure_ascii=True))
        return 0
    payload = {
        "decision": "block",
        "reason": detailed_reason,
    }
    print(json.dumps(payload, ensure_ascii=True))
    return 0


def _emit_pre_tool_hook(*, allowed: bool, reason: str = "") -> int:
    if allowed:
        print(
            json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                    },
                },
                ensure_ascii=True,
            ),
        )
        return 0
    print(
        json.dumps(
            {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                },
            },
            ensure_ascii=True,
        ),
    )
    return 0


def _pre_tool_decision(payload: dict[str, Any]) -> tuple[bool, str]:
    tool_name = str(payload.get("tool_name") or "").strip().lower().replace("-", "_")
    tool_input = payload.get("tool_input")
    command = str(tool_input.get("command") or "") if isinstance(tool_input, dict) else ""
    try:
        input_text = json.dumps(tool_input, ensure_ascii=True) if tool_input is not None else ""
    except (TypeError, ValueError):
        input_text = str(tool_input or "")
    searchable = f"{command}\n{input_text}".replace("\\", "/").lower()
    if not searchable.strip():
        return True, ""
    if "--accept" in searchable or "save_accepted_baseline" in searchable:
        return False, "BPD baseline acceptance must be a deliberate user action, not an agent-side mutation."

    protected = [path for path in _PROTECTED_AGENT_PATHS if path in searchable]
    if not protected:
        return True, ""
    if tool_name in {"apply_patch", "edit", "write"}:
        return False, f"Agent edits to protected BPD control files are blocked: {', '.join(protected)}"
    if command and _looks_like_read_only_command(command.replace("\\", "/").lower()):
        return True, ""
    return False, f"Agent mutation of protected BPD control files is blocked: {', '.join(protected)}"


def _looks_like_read_only_command(command: str) -> bool:
    return bool(
        re.search(
            r"(^|\s)(cat|type|get-content|gc|rg|grep|find|git\s+(diff|status|show|ls-files))(\s|$)",
            command,
        ),
    )


def run_guard(args: argparse.Namespace) -> int:
    try:
        root = (
            _git_project_root(Path.cwd())
            if bool(getattr(args, "git_root", False))
            else Path(args.project).expanduser().resolve()
        )
    except ValueError as exc:
        message = str(exc)
        if args.format == "codex-hook":
            return _emit_hook(passed=False, reason=message, findings=[], retry_active=False)
        print(message, file=sys.stderr)
        return 2
    if not root.is_dir():
        message = f"Project directory does not exist: {root}"
        if args.format == "codex-hook":
            return _emit_hook(passed=False, reason=message, findings=[], retry_active=False)
        print(message, file=sys.stderr)
        return 2

    try:
        contract = _load_guard_contract(root, getattr(args, "profile", None))
    except ValueError as exc:
        message = str(exc)
        if args.format == "codex-hook":
            return _emit_hook(passed=False, reason=message, findings=[], retry_active=False)
        print(message, file=sys.stderr)
        return 2
    profile = str(contract["profile"])

    changed = _changed_files(root) if bool(getattr(args, "changed", False)) else None
    if bool(getattr(args, "changed", False)) and not changed and not bool(getattr(args, "accept", False)):
        reason = "BPD guard: no changed files detected."
        if args.format == "codex-hook":
            return _emit_hook(passed=True, reason=reason, findings=[], retry_active=False)
        print(reason)
        return 0

    scan_changed, impact_scope = (
        _impact_scope(changed)
        if bool(getattr(args, "changed", False)) and changed
        else (None, "full-project")
    )
    report = asyncio.run(
        _scan(
            root,
            profile,
            scan_changed if bool(getattr(args, "changed", False)) else None,
            ruleset_path=contract.get("ruleset_path"),
            selected_rules=contract.get("selected_rules"),
            project_context_overrides=contract.get("project_context_overrides"),
            pr_gate_preset=str(contract.get("pr_gate_preset") or "balanced"),
        ),
    )
    if bool(getattr(args, "accept", False)):
        accepted = save_accepted_baseline(str(root), list(report.findings), profile=profile)
        reason = f"Accepted {accepted.finding_count} finding(s) as the explicit BPD baseline: {accepted.path}"
        if args.format == "codex-hook":
            return _emit_hook(passed=True, reason=reason, findings=[], retry_active=False)
        print(reason)
        return 0

    baseline_path = accepted_baseline_path(str(root))
    diff = compare_baseline_snapshot_file(
        str(root),
        list(report.findings),
        path=baseline_path,
        profile=profile,
    )
    if not diff.has_baseline:
        reason = (
            "BPD guard has no accepted baseline. After reviewing the scan, use "
            "'Accept current scan as guard baseline' in the AI Agent Rules panel "
            "or run the platform accept_command in .bpdoctor/guard.json."
        )
        if args.format == "codex-hook":
            return _emit_hook(
                # A missing baseline needs human setup, but repeatedly forcing
                # an agent continuation cannot safely create it. Warn and let
                # the turn finish until a user explicitly accepts one.
                passed=True,
                reason=reason,
                findings=[],
                retry_active=False,
            )
        print(reason, file=sys.stderr)
        return 2

    gate = evaluate_pr_gate(
        report,
        preset_name=str(contract.get("pr_gate_preset") or "balanced"),
        profile=profile,
        baseline_diff=diff,
    )
    blocking = [_finding_payload(f) for f in gate.blocking_findings]
    reason = (
        f"BPD guard passed: {len(diff.new_fingerprints)} new finding(s), "
        f"{len(blocking)} blocking."
        if gate.passed
        else "BPD guard blocked completion: " + "; ".join(
            f"{row['rule_id']} at {row['file']}:{row['line']}" for row in blocking[:8]
        )
    )
    if args.format == "codex-hook":
        return _emit_hook(
            passed=gate.passed,
            reason=reason,
            findings=blocking,
            retry_active=bool(args.stop_hook_active),
        )
    print(json.dumps(
        {
            "passed": gate.passed,
            "reason": reason,
            "baseline": str(baseline_path),
            "impact_scope": impact_scope,
            "changed_files": changed or [],
            "new_findings": len(diff.new_fingerprints),
            "blocking_findings": blocking,
            "warnings": list(getattr(report, "analysis_debug", {}).get("pipeline_stages", {}).get("warnings", []) or []),
        },
        indent=2,
        ensure_ascii=True,
    ))
    return 0 if gate.passed else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the BPD accepted-baseline regression guard.")
    parser.add_argument("--project", default=".", help="Project root to guard.")
    parser.add_argument("--git-root", action="store_true", help="Resolve the project from the current Git root.")
    parser.add_argument("--profile", default=None, help="BPD profile (defaults to the generated effective policy).")
    parser.add_argument("--changed", action="store_true", help="Scan Git-changed files and their impact scope.")
    parser.add_argument("--accept", action="store_true", help="Explicitly accept the completed scan as baseline.")
    parser.add_argument("--format", choices=("text", "json", "codex-hook"), default="text")
    parser.add_argument("--stop-hook-active", action="store_true")
    parser.add_argument("--hook-event", choices=("stop", "pre-tool-use"), default="stop")
    args = parser.parse_args(argv)
    if args.hook_event == "pre-tool-use":
        try:
            incoming = sys.stdin.read().strip()
            payload = json.loads(incoming) if incoming else {}
        except Exception:
            payload = {}
        allowed, reason = _pre_tool_decision(payload if isinstance(payload, dict) else {})
        return _emit_pre_tool_hook(allowed=allowed, reason=reason)
    if args.format == "codex-hook":
        try:
            incoming = sys.stdin.read().strip()
            if incoming:
                payload = json.loads(incoming)
                args.stop_hook_active = bool(payload.get("stop_hook_active", False))
        except Exception:
            pass
    return run_guard(args)

"""Build the machine-readable rule contract consumed by Codex guards."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any


def _s(value: Any) -> str:
    return str(value or "").strip()


def _git_remote(root: Path) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "config", "--get", "remote.origin.url"],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except Exception:
        pass
    return ""


def stable_project_id(root: Path) -> str:
    """Return an ID that survives clones and directory moves."""

    remote = _git_remote(root)
    identity = remote
    if not identity:
        for manifest in ("composer.json", "package.json"):
            candidate = root / manifest
            try:
                payload = json.loads(candidate.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(payload, dict) and _s(payload.get("name")):
                identity = f"{manifest}:{_s(payload['name']).lower()}"
                break
    identity = identity or _s(root.name).lower() or "project"
    return hashlib.sha256(identity.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _rule_statuses(report: Any) -> dict[str, dict[str, Any]]:
    debug = getattr(report, "analysis_debug", None)
    rows = debug.get("rule_execution", []) if isinstance(debug, dict) else []
    statuses: dict[str, dict[str, Any]] = {}
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict) or not _s(row.get("id")):
                continue
            statuses[_s(row["id"])] = {
                "status": _s(row.get("status")) or "unknown",
                "skip_reason": _s(row.get("skip_reason")),
                "finding_count": int(row.get("finding_count", 0) or 0),
                "execution_time_ms": float(row.get("execution_time_ms", 0.0) or 0.0),
            }
    if not statuses:
        for rule_id in getattr(report, "rules_effective", []) or []:
            statuses[_s(rule_id)] = {"status": "executed", "finding_count": 0}
    return statuses


def build_effective_policy(
    report: Any,
    *,
    rule_catalog: dict[str, Any] | None = None,
    signals: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a portable, explainable policy snapshot from one completed scan."""

    root = Path(_s(getattr(report, "project_path", "")) or ".").resolve()
    project_info = getattr(report, "project_info", None)
    info_payload: dict[str, Any] = {}
    if project_info is not None and hasattr(project_info, "model_dump"):
        try:
            info_payload = project_info.model_dump(mode="json")
        except Exception:
            info_payload = {}
    debug = getattr(report, "analysis_debug", {})
    project_context = debug.get("project_context", {}) if isinstance(debug, dict) else {}
    if not isinstance(project_context, dict):
        project_context = {}
    scan_contract = debug.get("scan_contract", {}) if isinstance(debug, dict) else {}
    if not isinstance(scan_contract, dict):
        scan_contract = {}

    catalog_rules: dict[str, dict[str, Any]] = {}
    for row in (rule_catalog or {}).get("rules", []) if isinstance(rule_catalog, dict) else []:
        if isinstance(row, dict) and _s(row.get("id")):
            catalog_rules[_s(row["id"])] = row

    statuses = _rule_statuses(report)
    all_ids = sorted(set(catalog_rules) | set(statuses))
    rules = []
    for rule_id in all_ids:
        metadata = dict(catalog_rules.get(rule_id) or {})
        execution = dict(statuses.get(rule_id) or {"status": "not-observed"})
        rules.append(
            {
                "id": rule_id,
                "status": execution.get("status", "not-observed"),
                "skip_reason": execution.get("skip_reason", ""),
                "finding_count": execution.get("finding_count", 0),
                "severity": _s(metadata.get("severity")) or "medium",
                "confidence": _s(metadata.get("confidence")) or "medium",
                "category": _s(metadata.get("category")) or "quality",
                "group": _s(metadata.get("group")),
                "applies_to": list(metadata.get("applies_to") or []),
                "detection_type": _s(metadata.get("detection_type")) or "regex",
                "analysis_cost": _s(metadata.get("analysis_cost")) or "low",
            },
        )

    profile = (
        _s(scan_contract.get("profile"))
        or _s(getattr(report, "baseline_profile", ""))
        or "balanced"
    )
    requested_gate = _s(scan_contract.get("pr_gate_preset")) or "balanced"
    try:
        from core.pr_gate import get_pr_gate_preset

        gate_preset = get_pr_gate_preset(requested_gate)
    except Exception:
        gate_preset = None
    gate_payload = {
        "blocking_statuses": ["executed"],
        "minimum_severity": "high",
        "minimum_confidence": 0.7,
        "baseline_mode": "accepted-only",
        "max_stop_retries": 1,
    }
    if gate_preset is not None:
        gate_payload.update(
            {
                "preset": str(gate_preset.name),
                "minimum_confidence": float(gate_preset.confidence_floor),
                "new_severities": list(gate_preset.fail_on_new_severities),
                "security_regressions": bool(gate_preset.fail_on_security_regressions),
                "security_minimum_severity": str(gate_preset.security_min_severity),
                "profile_floor_enabled": bool(gate_preset.fail_on_profile_floor),
                "profile_floor": str(gate_preset.profile_floor),
                "allowlisted_paths": list(gate_preset.allowlisted_paths),
                "allowlisted_extensions": list(gate_preset.allowlisted_extensions),
            },
        )
    stack = {
        "project_type": _s(info_payload.get("project_type")) or "unknown",
        "framework_version": _s(info_payload.get("framework_version")),
        "php_version": _s(info_payload.get("php_version")),
        "features": sorted(str(x) for x in (info_payload.get("features") or [])),
        "packages": sorted(str(x) for x in (info_payload.get("packages") or {}).keys()),
        "npm_packages": sorted(str(x) for x in (info_payload.get("npm_packages") or {}).keys()),
        "project_context": project_context,
        "signals": dict(signals or {}),
    }
    scanned_at = getattr(report, "scanned_at", None)
    generated_at = scanned_at.isoformat() if hasattr(scanned_at, "isoformat") else ""
    return {
        "schema_version": 1,
        "project_id": stable_project_id(root),
        "generated_from_scan": _s(getattr(report, "id", "")),
        "generated_at": generated_at,
        "profile": profile,
        "ruleset_path": _s(getattr(report, "ruleset_path", "")),
        "portable_ruleset_path": ".bpdoctor/effective-ruleset.json",
        "scan_request": {
            "selected_rules": (
                sorted(str(item) for item in scan_contract.get("selected_rules", []))
                if isinstance(scan_contract.get("selected_rules"), list)
                else None
            ),
            "project_context_overrides": (
                dict(scan_contract.get("project_context_overrides") or {})
                if isinstance(scan_contract.get("project_context_overrides"), dict)
                else {}
            ),
            "runtime_contract_mode": "off",
        },
        "stack": stack,
        "rules": rules,
        "gate": gate_payload,
        "scan_modes": {
            "stop": "changed-and-impact-expanded",
            "pre_push": "full-applicable",
            "scheduled": "full-project",
        },
        "baseline": {
            "accepted_path": ".bpdoctor/accepted-baseline.json",
            "last_observed_path": ".bpdoctor/last-observed.json",
            "auto_accept": False,
        },
    }


def policy_json(policy: dict[str, Any]) -> str:
    return json.dumps(policy, indent=2, ensure_ascii=True, sort_keys=True) + "\n"

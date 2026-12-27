"""Phase 01 — confidence / evidence declaration contract.

No detector behavior changes here: this pins the declarations Phase 06 will
calibrate (rule confidence level, evidence hook) so later diffs are measurable.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from core.rule_registry import REGISTERED_RULES

MANIFEST_PATH = Path(__file__).resolve().parents[2] / "rule_audit.yaml"

CONFIDENCE_LEVELS = {"low", "medium", "high"}
EVIDENCE_LEVELS = {"regex", "ast", "facts", "cross-file", "process", "mixed"}


def load_manifest() -> list[dict]:
    assert MANIFEST_PATH.exists(), f"missing audit manifest: {MANIFEST_PATH}"
    records = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(records, list) and records
    return records


def test_every_rule_declares_a_valid_confidence_level():
    bad = [
        rule_id
        for rule_id, cls in REGISTERED_RULES.items()
        if str(getattr(cls, "confidence", "")) not in CONFIDENCE_LEVELS
    ]
    assert not bad, f"rules with invalid confidence: {bad[:10]}"


def test_manifest_evidence_levels_are_valid():
    bad = [
        f"{r['rule_id']}={r.get('evidence_level')!r}"
        for r in load_manifest()
        if str(r.get("evidence_level") or "") not in EVIDENCE_LEVELS
    ]
    assert not bad, f"bad evidence_level entries: {bad[:10]}"


def test_manifest_evidence_matches_detector_declaration():
    mismatched = []
    by_id = {r["rule_id"]: r for r in load_manifest()}
    for rule_id, cls in REGISTERED_RULES.items():
        declared = str(getattr(cls, "detection_type", "regex") or "regex")
        recorded = str(by_id[rule_id].get("evidence_level") or "")
        # cross-file detectors read project facts; both spellings audit the same hook.
        normalized = "facts" if declared == "cross-file" else declared
        if recorded not in {declared, normalized}:
            mismatched.append(f"{rule_id}: detector={declared!r} manifest={recorded!r}")
    assert not mismatched, f"evidence drift: {mismatched[:10]}"


def test_critical_rules_do_not_hide_behind_missing_confidence():
    from schemas.finding import Severity

    missing = [
        rule_id
        for rule_id, cls in REGISTERED_RULES.items()
        if getattr(cls, "default_severity", None) == Severity.CRITICAL
        and str(getattr(cls, "confidence", "")) not in CONFIDENCE_LEVELS
    ]
    assert not missing, f"critical rules without confidence: {missing}"

"""Phase 01 — rule lifecycle audit contract.

Answers: which rules are unreviewed / internal / claim validation without evidence?
Fails when the audit manifest drifts from the runtime registry.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from core.rule_registry import REGISTERED_RULES, RUNTIME_RULES

MANIFEST_PATH = Path(__file__).resolve().parents[2] / "rule_audit.yaml"

STATUSES = {"unreviewed", "validated", "tune", "duplicate", "deprecate", "blocked"}
RECORD_FIELDS = {
    "rule_id",
    "status",
    "family",
    "public",
    "canonical_rule_id",
    "evidence_level",
    "reviewed_cases",
    "notes",
}


def load_manifest() -> list[dict]:
    assert MANIFEST_PATH.exists(), f"missing audit manifest: {MANIFEST_PATH}"
    records = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(records, list) and records, "audit manifest must be a non-empty list"
    return records


def records_by_id(records: list[dict]) -> dict[str, dict]:
    by_id: dict[str, dict] = {}
    for record in records:
        assert RECORD_FIELDS.issubset(record.keys()), f"record missing fields: {record.get('rule_id')}"
        rule_id = record["rule_id"]
        assert rule_id not in by_id, f"duplicate audit record: {rule_id}"
        by_id[rule_id] = record
    return by_id


def get_unreviewed(records: list[dict]) -> list[str]:
    return sorted(r["rule_id"] for r in records if r["status"] == "unreviewed")


def get_internal(records: list[dict]) -> list[str]:
    return sorted(r["rule_id"] for r in records if not r["public"])


def test_every_registered_rule_has_audit_record():
    by_id = records_by_id(load_manifest())
    missing = sorted(set(REGISTERED_RULES) - set(by_id))
    assert not missing, f"runtime rules without audit record: {missing[:10]}"


def test_no_audit_record_references_nonexistent_rule():
    by_id = records_by_id(load_manifest())
    phantom = sorted(set(by_id) - set(REGISTERED_RULES))
    assert not phantom, f"audit records for nonexistent rules: {phantom[:10]}"


def test_status_values_are_valid():
    for record in load_manifest():
        assert record["status"] in STATUSES, f"{record['rule_id']}: bad status {record['status']!r}"


def test_duplicate_rules_have_canonical_owner():
    by_id = records_by_id(load_manifest())
    for rule_id, record in by_id.items():
        if record["status"] != "duplicate":
            continue
        canonical = str(record.get("canonical_rule_id") or "")
        assert canonical and canonical != rule_id, f"{rule_id}: duplicate without canonical owner"
        assert canonical in REGISTERED_RULES, f"{rule_id}: canonical {canonical!r} not registered"
        assert by_id[canonical]["public"], f"{rule_id}: canonical {canonical!r} is not public"


def test_internal_rules_are_not_public_runtime_rules():
    by_id = records_by_id(load_manifest())
    for rule_id in get_internal(load_manifest()):
        record = by_id[rule_id]
        canonical = str(record.get("canonical_rule_id") or "")
        assert canonical and canonical != rule_id, f"{rule_id}: internal without canonical_rule_id"
        assert rule_id not in RUNTIME_RULES, (
            f"{rule_id}: internal/wrapped rule exposed as public runtime rule"
        )


def test_validated_rules_have_corpus_evidence():
    by_id = records_by_id(load_manifest())
    without_evidence = [
        rule_id
        for rule_id, record in by_id.items()
        if record["status"] == "validated" and not record.get("reviewed_cases")
    ]
    assert not without_evidence, f"rules claim validation without evidence: {without_evidence[:10]}"


def test_reviewed_cases_are_nonempty_strings():
    for record in load_manifest():
        cases = record.get("reviewed_cases") or []
        assert isinstance(cases, list), f"{record['rule_id']}: reviewed_cases must be a list"
        for case in cases:
            assert str(case).strip(), f"{record['rule_id']}: empty reviewed_cases entry"

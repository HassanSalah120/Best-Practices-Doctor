"""Phase 01 — overlap family audit contract.

Answers: which family owns each overlap candidate?
Seed families come from bpd-rule-trust-hardening-plan/rules/OVERLAP_FAMILIES.md;
relations are candidates until Phase 02 proves them with fixtures.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml
from core.rule_registry import REGISTERED_RULES, RUNTIME_RULES, WRAPPED_INTERNAL_RULES

MANIFEST_PATH = Path(__file__).resolve().parents[2] / "rule_audit.yaml"

FAMILY_RE = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*$")

# Seed slugs from OVERLAP_FAMILIES.md sections A–V. New slugs may only be
# introduced by a Phase 02 overlap decision record.
SEED_FAMILIES = {
    "authorization-ownership",
    "sql-raw-safety",
    "react-dangerous-html",
    "debug-exposure",
    "rate-limiting",
    "redirect-safety",
    "react-list-keys",
    "error-boundaries",
    "memoization-hooks",
    "tenancy",
    "queue-async",
    "file-upload-archive",
    "security-headers-csp",
    "cache-behavior",
    "large-data-pagination",
    "controller-architecture",
    "api-response-shape",
    "inertia-api-boundary",
    "async-react-handlers",
    "accessibility-focus",
    "tailwind-css-values",
    "suggestion-advisory",
}


def load_manifest() -> list[dict]:
    assert MANIFEST_PATH.exists(), f"missing audit manifest: {MANIFEST_PATH}"
    records = yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert isinstance(records, list) and records
    return records


def family_of(records: list[dict], rule_id: str) -> str:
    for record in records:
        if record["rule_id"] == rule_id:
            return str(record.get("family") or "")
    raise AssertionError(f"no audit record for {rule_id}")


def members_of(records: list[dict], family: str) -> list[str]:
    return sorted(r["rule_id"] for r in records if str(r.get("family") or "") == family)


def test_family_names_are_wellformed_seed_slugs():
    malformed: list[str] = []
    unknown: list[str] = []
    for record in load_manifest():
        family = str(record.get("family") or "")
        if not family:
            continue  # independent / pending Phase 02 assignment
        if not FAMILY_RE.match(family):
            malformed.append(f"{record['rule_id']}={family!r}")
        elif family not in SEED_FAMILIES:
            unknown.append(f"{record['rule_id']}={family!r}")
    assert not malformed, f"malformed family names: {malformed[:10]}"
    assert not unknown, f"families without Phase 02 decision: {unknown[:10]}"


def test_wrapped_families_keep_canonical_ownership():
    records = load_manifest()
    by_id = {r["rule_id"]: r for r in records}
    for internal_id, canonical_id in WRAPPED_INTERNAL_RULES.items():
        assert internal_id in by_id, f"wrapped rule missing audit record: {internal_id}"
        record = by_id[internal_id]
        assert record["public"] is False, f"{internal_id}: wrapped rule must be non-public"
        assert record["canonical_rule_id"] == canonical_id, (
            f"{internal_id}: canonical must be {canonical_id}"
        )
        assert str(record.get("family") or ""), f"{internal_id}: wrapped rule needs a family"
        assert canonical_id in RUNTIME_RULES, f"{internal_id}: canonical {canonical_id} not runtime"
        assert by_id[canonical_id]["public"] is True


def test_duplicate_rules_carry_family_ownership():
    for record in load_manifest():
        if record["status"] == "duplicate":
            assert str(record.get("family") or ""), (
                f"{record['rule_id']}: duplicate without owning family"
            )


def test_react_dangerous_html_family_has_both_detectors():
    # First recommended Phase 02 fixture: both sinks inspect dangerouslySetInnerHTML.
    records = load_manifest()
    members = members_of(records, "react-dangerous-html")
    assert "dangerous-html-sink-without-sanitizer" in members
    assert "no-dangerously-set-inner-html" in members


def test_seed_families_are_represented():
    records = load_manifest()
    represented = {str(r.get("family") or "") for r in records} - {""}
    assert represented.issubset(SEED_FAMILIES)
    assert "react-dangerous-html" in represented
    assert "debug-exposure" in represented
    assert "rate-limiting" in represented

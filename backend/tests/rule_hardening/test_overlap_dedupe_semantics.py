"""Phase 07 — overlap/exact dedupe semantics (engine unit level).

Covers the required matrix directly against RuleEngine helpers with
synthetic findings:
- same family + same scope → collapse;
- same family + different scope → keep both;
- different family + same scope → keep both;
- deterministic primary selection;
- overlap_rank beats generic severity when deliberately set;
- suppressed rule IDs preserved with secondary evidence;
- exact dedupe stays rule-ID-sensitive.
"""

from __future__ import annotations

from core.rule_engine import RuleEngine, create_engine
from core.ruleset import Ruleset
from schemas.finding import (
    Category,
    Finding,
    FindingClassification,
    Severity,
)


def _finding(
    rule_id: str,
    *,
    severity: Severity = Severity.MEDIUM,
    classification: FindingClassification = FindingClassification.RISK,
    confidence: float = 0.8,
    context: str = "scope-a",
    group: str = "",
    rank: int = 0,
    title: str = "title",
) -> Finding:
    metadata: dict[str, object] = {}
    if group:
        metadata = {
            "overlap_group": group,
            "overlap_scope": context,
            "overlap_rank": rank,
        }
    return Finding(
        rule_id=rule_id,
        title=title,
        context=context,
        category=Category.SECURITY,
        severity=severity,
        classification=classification,
        file="a.php",
        line_start=1,
        description="d",
        why_it_matters="w",
        suggested_fix="f",
        confidence=confidence,
        metadata=metadata,
    )


def _engine() -> RuleEngine:
    return create_engine(ruleset=Ruleset())


def test_same_family_same_scope_collapses():
    engine = _engine()
    out = engine._apply_overlap_dedupe(
        [
            _finding("rule-a", group="fam", context="s1", rank=80),
            _finding("rule-b", group="fam", context="s1", rank=70),
        ]
    )
    assert [f.rule_id for f in out] == ["rule-a"]
    assert out[0].metadata["suppressed_overlap_rules"] == ["rule-b"]
    assert any(
        str(sig).startswith("overlap_suppressed=rule-b")
        for sig in out[0].evidence_signals
    )


def test_same_family_different_scope_keeps_both():
    engine = _engine()
    out = engine._apply_overlap_dedupe(
        [
            _finding("rule-a", group="fam", context="s1", rank=80),
            _finding("rule-b", group="fam", context="s2", rank=70),
        ]
    )
    assert sorted(f.rule_id for f in out) == ["rule-a", "rule-b"]


def test_different_family_same_scope_keeps_both():
    engine = _engine()
    out = engine._apply_overlap_dedupe(
        [
            _finding("rule-a", group="fam-1", context="s1", rank=80),
            _finding("rule-b", group="fam-2", context="s1", rank=70),
        ]
    )
    assert sorted(f.rule_id for f in out) == ["rule-a", "rule-b"]


def test_findings_without_group_pass_through():
    engine = _engine()
    out = engine._apply_overlap_dedupe(
        [_finding("rule-a", context="s1"), _finding("rule-b", context="s1")]
    )
    assert sorted(f.rule_id for f in out) == ["rule-a", "rule-b"]


def test_primary_selection_is_deterministic():
    engine = _engine()
    first = [
        _finding("rule-a", group="fam", context="s1", rank=80),
        _finding("rule-b", group="fam", context="s1", rank=70),
    ]
    second = list(reversed(first))
    out_first = engine._apply_overlap_dedupe(first)
    out_second = engine._apply_overlap_dedupe(second)
    assert [f.rule_id for f in out_first] == [f.rule_id for f in out_second] == ["rule-a"]


def test_overlap_rank_beats_generic_severity():
    engine = _engine()
    out = engine._apply_overlap_dedupe(
        [
            _finding("specific", severity=Severity.MEDIUM, group="fam", context="s1", rank=80),
            _finding("generic", severity=Severity.CRITICAL, group="fam", context="s1", rank=70),
        ]
    )
    assert [f.rule_id for f in out] == ["specific"]


def test_severity_breaks_ties_without_rank():
    engine = _engine()
    out = engine._apply_overlap_dedupe(
        [
            _finding("low", severity=Severity.LOW, group="fam", context="s1"),
            _finding("high", severity=Severity.HIGH, group="fam", context="s1"),
        ]
    )
    assert [f.rule_id for f in out] == ["high"]


def test_exact_dedupe_stays_rule_id_sensitive():
    engine = _engine()
    out = engine._apply_exact_dedupe(
        [
            _finding("rule-a", context="s1", title="same"),
            _finding("rule-b", context="s1", title="same"),
        ]
    )
    # Cross-rule identity must stay explicit: same location from two rules
    # is NOT an exact duplicate.
    assert sorted(f.rule_id for f in out) == ["rule-a", "rule-b"]


def test_exact_dedupe_collapses_same_rule_repeats():
    engine = _engine()
    out = engine._apply_exact_dedupe(
        [
            _finding("rule-a", context="s1", title="same"),
            _finding("rule-a", context="s1", title="same"),
        ]
    )
    assert [f.rule_id for f in out] == ["rule-a"]


def test_sub_metrics_split_exact_and_overlap():
    engine = _engine()
    findings = [
        _finding("rule-a", group="fam", context="s1", rank=80),
        _finding("rule-b", group="fam", context="s1", rank=70),
        _finding("rule-c", context="s1", title="same"),
        _finding("rule-c", context="s1", title="same"),
    ]
    before_exact = len(findings)
    after_exact = engine._apply_exact_dedupe(findings)
    assert before_exact - len(after_exact) == 1
    before_overlap = len(after_exact)
    after_overlap = engine._apply_overlap_dedupe(after_exact)
    assert before_overlap - len(after_overlap) == 1

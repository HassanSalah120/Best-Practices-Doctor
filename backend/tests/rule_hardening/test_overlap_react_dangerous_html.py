"""Phase 02 — overlap proof: react-dangerous-html family.

Proves with fixtures that `dangerous-html-sink-without-sanitizer` (HIGH, ast
hook, first-sink-only) and `no-dangerously-set-inner-html` (CRITICAL, regex
hook, per-line) fire on the same root sink with no shared overlap identity,
so one unsanitized sink yields two final findings. No detector changes here.
"""

from __future__ import annotations

from pathlib import Path

from analysis.facts_builder import FactsBuilder
from analysis.metrics_analyzer import MetricsAnalyzer
from core.detector import ProjectDetector
from core.rule_engine import create_engine
from core.ruleset import RuleConfig, Ruleset
from rules.react.dangerous_html_sink_without_sanitizer import (
    DangerousHtmlSinkWithoutSanitizerRule,
)
from rules.react.no_dangerously_set_inner_html import NoDangerouslySetInnerHtmlRule
from schemas.facts import Facts

RULE_A = "dangerous-html-sink-without-sanitizer"
RULE_B = "no-dangerously-set-inner-html"


def _facts() -> Facts:
    return Facts(project_path=".")


def _run_both(filename: str, content: str):
    facts = _facts()
    findings_a = DangerousHtmlSinkWithoutSanitizerRule(RuleConfig()).analyze_ast(
        file_path=filename, content=content, facts=facts, metrics=None
    )
    findings_b = NoDangerouslySetInnerHtmlRule(RuleConfig()).analyze_regex(
        file_path=filename, content=content, facts=facts, metrics=None
    )
    return findings_a, findings_b


UNSANITIZED = """import React from 'react';
export const Bio = ({ html }) => {
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
};
"""

DOMPURIFY = """import React from 'react';
import DOMPurify from 'dompurify';
export const Bio = ({ html }) => {
  const clean = DOMPurify.sanitize(html);
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
};
"""

GENERIC_SANITIZE = """import React from 'react';
export const Bio = ({ html }) => {
  const clean = sanitize(html);
  return <div dangerouslySetInnerHTML={{ __html: clean }} />;
};
"""

COMMENT_ONLY = """import React from 'react';
// We avoid dangerouslySetInnerHTML here for safety
export const Safe = () => <div>hello</div>;
"""

MULTI_SINK = """import React from 'react';
export const Multi = ({ a, b }) => (
  <>
    <div dangerouslySetInnerHTML={{ __html: a }} />
    <span dangerouslySetInnerHTML={{ __html: b }} />
  </>
);
"""

STYLE_TAG = """import React from 'react';
export const S = ({ css }) => (
  <style dangerouslySetInnerHTML={{ __html: css }} />
);
"""

MIXED_SAFE_UNSAFE = """import React from 'react';
import DOMPurify from 'dompurify';
export const Mixed = ({ ok, bad }) => (
  <>
    <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(ok) }} />
    <div dangerouslySetInnerHTML={{ __html: bad }} />
  </>
);
"""


def test_unsanitized_sink_fires_both_detectors():
    findings_a, findings_b = _run_both("src/Unsanitized.tsx", UNSANITIZED)
    assert len(findings_a) == 1 and findings_a[0].rule_id == RULE_A
    assert len(findings_b) == 1 and findings_b[0].rule_id == RULE_B
    # Same root sink, same line, two severities.
    assert findings_a[0].line_start == findings_b[0].line_start == 3
    assert {f.severity.value for f in (*findings_a, *findings_b)} == {"high", "critical"}


def test_dompurify_sink_silences_both():
    findings_a, findings_b = _run_both("src/DomPurify.tsx", DOMPURIFY)
    assert findings_a == [] and findings_b == []


def test_generic_sanitize_call_silences_both():
    findings_a, findings_b = _run_both("src/Generic.tsx", GENERIC_SANITIZE)
    assert findings_a == [] and findings_b == []


def test_comment_only_text_is_silent():
    findings_a, findings_b = _run_both("src/Comment.tsx", COMMENT_ONLY)
    assert findings_a == [] and findings_b == []


def test_multiple_sinks_collapse_rule_a_but_not_rule_b():
    findings_a, findings_b = _run_both("src/Multi.tsx", MULTI_SINK)
    assert len(findings_a) == 1, "rule A reports only the first sink per file"
    assert len(findings_b) == 2, "rule B reports per sink line"
    assert sorted(f.line_start for f in findings_b) == [4, 5]


def test_style_tag_sink_fires_both():
    findings_a, findings_b = _run_both("src/Style.tsx", STYLE_TAG)
    assert len(findings_a) == 1 and len(findings_b) == 1


def test_mixed_safe_and_unsafe_sink_reports_only_unsafe():
    # Phase 06: per-sink evidence segments — the safe sink's sanitizer no
    # longer suppresses the adjacent unsafe sink.
    findings_a, findings_b = _run_both("src/Mixed.tsx", MIXED_SAFE_UNSAFE)
    assert len(findings_a) == 1 and findings_a[0].line_start == 6
    assert findings_b == []


def _run_engine(files: dict[str, str]):
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "src").mkdir()
        for name, content in files.items():
            (root / "src" / name).write_text(content, encoding="utf-8")
        (root / "package.json").write_text(
            '{"dependencies":{"react":"19.0.0"}}', encoding="utf-8"
        )
        project_info = ProjectDetector(str(root)).detect()
        facts = FactsBuilder(project_info).build()
        metrics = MetricsAnalyzer().analyze(facts)
        engine = create_engine(ruleset=Ruleset(), selected_rules=[RULE_A, RULE_B])
        return engine.run(facts, metrics, project_info.project_type.value)


def test_engine_emits_duplicate_final_findings_for_one_sink():
    result = _run_engine({"Unsanitized.tsx": UNSANITIZED})
    assert result.rules_run == 2
    final_ids = sorted(f.rule_id for f in result.findings)
    # Phase 04: shared overlap identity collapses the two detector outputs
    # for the same root sink; the specific detector owns the finding.
    assert final_ids == [RULE_A]
    assert result.findings[0].metadata["suppressed_overlap_rules"] == [RULE_B]
    assert result.deduped_overlap_count == 1


def test_engine_finding_metadata_has_no_shared_overlap_identity():
    result = _run_engine({"Unsanitized.tsx": UNSANITIZED})
    groups = {
        (f.metadata or {}).get("overlap_group") if isinstance(f.metadata, dict) else None
        for f in result.findings
    }
    # Phase 04: the surviving finding carries the shared family identity.
    assert groups == {"react-dangerous-html"}, f"unexpected overlap identity: {groups}"

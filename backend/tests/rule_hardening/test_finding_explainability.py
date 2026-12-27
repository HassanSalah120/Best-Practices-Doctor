"""Phase 10 — finding explainability contracts.

One canonical-overlap finding answers the exit-gate questions (trigger,
evidence, confidence, fix, contributors); an independent same-family finding
stays separate; serialization preserves every field.
"""

from __future__ import annotations

import json
from pathlib import Path

from analysis.facts_builder import FactsBuilder
from analysis.metrics_analyzer import MetricsAnalyzer
from core.detector import ProjectDetector
from core.rule_engine import create_engine
from core.ruleset import Ruleset
from core.trust import _contributing_detectors, enrich_findings_with_trust


def _run_engine(files: dict[str, str], rule_ids: list[str]):
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, content in files.items():
            target = root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        project_info = ProjectDetector(str(root)).detect()
        facts = FactsBuilder(project_info).build()
        metrics = MetricsAnalyzer().analyze(facts)
        engine = create_engine(ruleset=Ruleset(), selected_rules=list(rule_ids))
        return engine.run(facts, metrics, "react")


SINK_PKG = '{"dependencies":{"react":"19.0.0"}}'
SINK = (
    "import React from 'react';\n"
    "export const Bio = ({ html }) => {\n"
    "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
    "};\n"
)


def _canonical_finding():
    result = _run_engine(
        {"src/Bio.tsx": SINK, "package.json": SINK_PKG},
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
    )
    assert len(result.findings) == 1
    (finding,) = result.findings
    enrich_findings_with_trust([finding], profile_name="balanced")
    return finding


def test_canonical_finding_answers_exit_gate_questions():
    finding = _canonical_finding()
    assert finding.file.endswith("Bio.tsx") and finding.line_start == 3
    assert finding.evidence_signals and any("sink" in s for s in finding.evidence_signals)
    assert 0.0 < finding.confidence <= 1.0
    assert finding.suggested_fix
    assert finding.why_flagged and "dangerous-html-sink-without-sanitizer" in finding.why_flagged
    assert finding.why_not_ignored
    assert "no-dangerously-set-inner-html" in finding.why_flagged
    assert finding.metadata["trust"]["contributing_detectors"] == [
        "no-dangerously-set-inner-html"
    ]


def test_contributing_detectors_cover_wrapper_provenance():
    finding = _canonical_finding()
    finding.metadata["source_rule_ids"] = ["inner-a", "inner-b"]
    assert _contributing_detectors(finding) == [
        "inner-a",
        "inner-b",
        "no-dangerously-set-inner-html",
    ]


def test_independent_same_family_finding_stays_separate():
    # Two sinks on different lines are different root scopes: both survive,
    # each without contributors.
    multi = (
        "import React from 'react';\n"
        "export const Multi = ({ a, b }) => (\n"
        "  <>\n"
        "    <div dangerouslySetInnerHTML={{ __html: a }} />\n"
        "    <span dangerouslySetInnerHTML={{ __html: b }} />\n"
        "  </>\n"
        ");\n"
    )
    result = _run_engine(
        {"src/Multi.tsx": multi, "package.json": SINK_PKG},
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
    )
    assert len(result.findings) == 2
    for finding in result.findings:
        enrich_findings_with_trust([finding], profile_name="balanced")
        assert finding.why_flagged


def test_finding_serialization_preserves_explainability_fields():
    finding = _canonical_finding()
    payload = json.loads(finding.model_dump_json())
    for field in (
        "why_flagged",
        "why_not_ignored",
        "evidence_signals",
        "confidence",
        "metadata",
    ):
        assert field in payload, field
    assert payload["metadata"]["trust"]["contributing_detectors"] == [
        "no-dangerously-set-inner-html"
    ]
    assert "suppressed_overlap_rules" in payload["metadata"]

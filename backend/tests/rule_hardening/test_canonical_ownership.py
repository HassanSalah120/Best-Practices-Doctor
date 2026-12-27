"""Phase 04 — canonical ownership (required test cycle).

Each test builds a small project, runs the FULL engine over the family
members, and asserts ONE final public finding with the specific detector as
owner. These tests FAIL before the Pattern B metadata / wrapper fixes.
"""

from __future__ import annotations

from pathlib import Path

from analysis.facts_builder import FactsBuilder
from analysis.metrics_analyzer import MetricsAnalyzer
from core.detector import ProjectDetector
from core.rule_engine import create_engine
from core.ruleset import Ruleset


def _run_engine(files: dict[str, str], rule_ids: list[str], project_type: str = ""):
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
        result = engine.run(facts, metrics, project_type or project_info.project_type.value)
        return result


REACT_PKG = '{"dependencies":{"react":"19.0.0"}}'


def test_dangerous_html_single_sink_has_one_owner():
    result = _run_engine(
        {
            "src/Bio.tsx": (
                "import React from 'react';\n"
                "export const Bio = ({ html }) => {\n"
                "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
                "};\n"
            ),
            "package.json": REACT_PKG,
        },
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
        project_type="react",
    )
    assert [f.rule_id for f in result.findings] == ["dangerous-html-sink-without-sanitizer"]
    assert result.findings[0].metadata["suppressed_overlap_rules"] == [
        "no-dangerously-set-inner-html"
    ]


def test_index_key_has_specific_owner():
    result = _run_engine(
        {
            "src/L.tsx": (
                "export const L = ({items}) => "
                "<ul>{items.map((i, idx) => <li key={idx}>{i.name}</li>)}</ul>;\n"
            ),
            "package.json": REACT_PKG,
        },
        ["react-no-array-index-key", "unstable-react-key"],
        project_type="react",
    )
    assert [f.rule_id for f in result.findings] == ["react-no-array-index-key"]
    assert result.findings[0].metadata["suppressed_overlap_rules"] == ["unstable-react-key"]


def test_random_key_has_specific_owner():
    result = _run_engine(
        {
            "src/L.tsx": (
                "export const L = ({items}) => "
                "<ul>{items.map(i => <li key={Math.random()}>{i.name}</li>)}</ul>;\n"
            ),
            "package.json": REACT_PKG,
        },
        ["react-no-random-key", "unstable-react-key"],
        project_type="react",
    )
    assert [f.rule_id for f in result.findings] == ["react-no-random-key"]


def test_unguarded_handler_has_one_owner():
    result = _run_engine(
        {
            "resources/js/pages/SaveForm.tsx": (
                "function SaveForm() {\n"
                "  const handleSave = async () => {\n"
                "    await api.post('/save');\n"
                "  };\n"
                "  return <button onClick={handleSave}>Save</button>;\n"
                "}\n"
            ),
            "package.json": REACT_PKG,
        },
        ["unhandled-promise-in-handler", "unsafe-async-handler-without-guard"],
        project_type="react",
    )
    assert [f.rule_id for f in result.findings] == ["unhandled-promise-in-handler"]
    assert result.findings[0].metadata["suppressed_overlap_rules"] == [
        "unsafe-async-handler-without-guard"
    ]


def test_tainted_redirect_has_one_sink_finding():
    result = _run_engine(
        {
            "app/Http/Controllers/AuthController.php": (
                "<?php\nreturn redirect()->to($request->input('next'));\n"
            ),
            "composer.json": '{"name":"acme/app"}',
        },
        ["unsafe-redirect"],
        project_type="laravel_blade",
    )
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "unsafe-redirect"
    sources = result.findings[0].metadata.get("source_rule_ids") or []
    assert set(sources) == {"unsafe-external-redirect", "unvalidated-login-redirect"}

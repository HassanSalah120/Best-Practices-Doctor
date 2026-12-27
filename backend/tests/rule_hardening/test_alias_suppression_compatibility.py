"""Phase 04 — alias / suppression / selection compatibility.

Proves canonicalization did not silently redirect user intent:
- wrapped/internal IDs still resolve (aliases);
- selected-rule runs stay predictable;
- ruleset config alias fallback works;
- inline @bpd-ignore is rule-specific (winner vs loser documented);
- expirations and unrelated findings behave.
"""

from __future__ import annotations

from pathlib import Path

from analysis.facts_builder import FactsBuilder
from analysis.metrics_analyzer import MetricsAnalyzer
from core.detector import ProjectDetector
from core.rule_engine import create_engine, resolve_rule_alias
from core.rule_registry import RUNTIME_RULES, WRAPPED_INTERNAL_RULES
from core.ruleset import RuleConfig, Ruleset

REACT_PKG = '{"dependencies":{"react":"19.0.0"}}'
SINK = (
    "import React from 'react';\n"
    "export const Bio = ({ html }) => {\n"
    "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
    "};\n"
)


def _run_engine(files: dict[str, str], rule_ids: list[str] | None = None, project_type: str = ""):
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
        engine = create_engine(ruleset=Ruleset(), selected_rules=rule_ids)
        return engine.run(facts, metrics, project_type or project_info.project_type.value)


def test_wrapped_ids_still_resolve_to_canonicals():
    for internal, canonical in WRAPPED_INTERNAL_RULES.items():
        assert resolve_rule_alias(internal) == canonical
        assert canonical in RUNTIME_RULES


def test_selecting_loser_runs_loser_alone():
    result = _run_engine(
        {"src/Bio.tsx": SINK, "package.json": REACT_PKG},
        ["no-dangerously-set-inner-html"],
    )
    assert [f.rule_id for f in result.findings] == ["no-dangerously-set-inner-html"]


def test_selecting_winner_runs_winner_alone():
    result = _run_engine(
        {"src/Bio.tsx": SINK, "package.json": REACT_PKG},
        ["dangerous-html-sink-without-sanitizer"],
    )
    assert [f.rule_id for f in result.findings] == ["dangerous-html-sink-without-sanitizer"]


def test_ruleset_config_alias_fallback_for_wrapped_id():
    rules = {
        "missing-rate-limiting": RuleConfig(enabled=True),
        "missing-throttle-on-auth-api-routes": RuleConfig(enabled=False),
    }
    ruleset = Ruleset(rules=rules, name="compat")
    assert ruleset.get_rule_config("missing-rate-limiting").enabled is True


def test_inline_ignore_is_rule_specific_across_owners():
    # Baseline-identical semantics: suppressing the winner leaves the loser
    # visible (as before canonicalization); full silence needs both IDs.
    # Suppressions are NOT broadened across Pattern B pairs.
    files = {
        "src/Bio.tsx": (
            "import React from 'react';\n"
            "export const Bio = ({ html }) => {\n"
            "  // @bpd-ignore dangerous-html-sink-without-sanitizer\n"
            "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
            "};\n"
        ),
        "package.json": REACT_PKG,
    }
    result = _run_engine(
        files,
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
    )
    assert [f.rule_id for f in result.findings] == ["no-dangerously-set-inner-html"]


def test_inline_ignore_loser_keeps_winner_visible():
    # Documented Pattern B behavior: suppressions stay rule-specific; the
    # surviving owner still reports the concern under its own ID.
    files = {
        "src/Bio.tsx": (
            "import React from 'react';\n"
            "export const Bio = ({ html }) => {\n"
            "  // @bpd-ignore no-dangerously-set-inner-html\n"
            "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
            "};\n"
        ),
        "package.json": REACT_PKG,
    }
    result = _run_engine(
        files,
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
    )
    assert [f.rule_id for f in result.findings] == ["dangerous-html-sink-without-sanitizer"]


def test_ignore_expiration_restores_finding():
    files = {
        "src/Bio.tsx": (
            "import React from 'react';\n"
            "export const Bio = ({ html }) => {\n"
            "  // @bpd-ignore dangerous-html-sink-without-sanitizer until:2000-01-01\n"
            "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
            "};\n"
        ),
        "package.json": REACT_PKG,
    }
    result = _run_engine(
        files,
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
    )
    # Expired suppression is ignored; collapse still yields the owner only.
    assert [f.rule_id for f in result.findings] == ["dangerous-html-sink-without-sanitizer"]


def test_unrelated_finding_ignores_foreign_suppression():
    files = {
        "src/Bio.tsx": (
            "import React from 'react';\n"
            "export const Bio = ({ html }) => {\n"
            "  // @bpd-ignore react-no-array-index-key\n"
            "  return <div dangerouslySetInnerHTML={{ __html: html }} />;\n"
            "};\n"
        ),
        "package.json": REACT_PKG,
    }
    result = _run_engine(
        files,
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
    )
    assert [f.rule_id for f in result.findings] == ["dangerous-html-sink-without-sanitizer"]


def test_winner_fingerprint_stable_across_canonicalization():
    # The surviving owner's identity must not churn: same file/scope keeps
    # the same fingerprint before/after sibling collapse.
    result = _run_engine(
        {"src/Bio.tsx": SINK, "package.json": REACT_PKG},
        ["dangerous-html-sink-without-sanitizer"],
    )
    solo_fp = result.findings[0].fingerprint
    result = _run_engine(
        {"src/Bio.tsx": SINK, "package.json": REACT_PKG},
        ["dangerous-html-sink-without-sanitizer", "no-dangerously-set-inner-html"],
    )
    assert result.findings[0].fingerprint == solo_fp


def test_suppressing_wrapped_id_silences_canonical_finding():
    # Compatibility window: suppressions written against an internal ID keep
    # working after canonicalization via wrapper provenance.
    files = {
        ".env.example": "APP_ENV=production\n# @bpd-ignore debug-mode-exposure\nAPP_DEBUG=true\n",
    }
    result = _run_engine(files, ["debug-exposure-risk"], project_type="laravel_blade")
    assert [f.rule_id for f in result.findings] == []


def test_suppressing_canonical_id_silences_canonical_finding():
    files = {
        ".env.example": "APP_ENV=production\n# @bpd-ignore debug-exposure-risk\nAPP_DEBUG=true\n",
    }
    result = _run_engine(files, ["debug-exposure-risk"], project_type="laravel_blade")
    assert [f.rule_id for f in result.findings] == []


def test_suppressing_unrelated_id_keeps_canonical_finding():
    files = {
        ".env.example": "APP_ENV=production\n# @bpd-ignore missing-rate-limiting\nAPP_DEBUG=true\n",
    }
    result = _run_engine(files, ["debug-exposure-risk"], project_type="laravel_blade")
    assert [f.rule_id for f in result.findings] == ["debug-exposure-risk"]

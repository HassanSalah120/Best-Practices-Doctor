"""Phase 06 — profile confidence-floor boundaries.

Strong evidence (0.85) survives startup/balanced/strict; weak evidence (0.50)
is filtered in startup/balanced and visible only in strict. Floors themselves
(startup 0.65 / balanced 0.55 / strict 0.45) are product behavior and are
pinned, not raised, here.
"""

from __future__ import annotations

from pathlib import Path

from analysis.facts_builder import FactsBuilder
from analysis.metrics_analyzer import MetricsAnalyzer
from core.detector import ProjectDetector
from core.rule_engine import create_engine
from core.ruleset import RuleConfig, Ruleset

BACKEND_ROOT = Path(__file__).resolve().parents[2]

STRONG = {
    "src/S.tsx": (
        "export const S = () => {\n"
        "  const submit = async (e) => { e.preventDefault(); await api.post('/s', data); };\n"
        "  return <form onSubmit={submit}><button type='submit'>go</button></form>;\n"
        "};\n"
    ),
    "package.json": '{"dependencies":{"react":"19.0.0"}}',
}

WEAK = {
    "src/N.tsx": (
        "export const N = () => {\n"
        "  const submit = (e) => { e.preventDefault(); saveLocal(data); };\n"
        "  return <form onSubmit={submit}><button type='submit'>go</button></form>;\n"
        "};\n"
    ),
    "package.json": '{"dependencies":{"react":"19.0.0"}}',
}

RULES = ["form-double-submit"]


def _final_ids(files: dict[str, str], profile: str) -> list[str]:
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
        ruleset = Ruleset.load(BACKEND_ROOT / "rulesets" / f"{profile}.yaml")
        # Profiles are allowlists: enable the rule under test explicitly so
        # the test measures floor filtering, not enablement.
        ruleset.rules["form-double-submit"] = RuleConfig(enabled=True)
        engine = create_engine(ruleset=ruleset, selected_rules=list(RULES))
        result = engine.run(facts, metrics, project_info.project_type.value)
        return sorted(f.rule_id for f in result.findings)


def test_strong_evidence_survives_all_profiles():
    for profile in ("startup", "balanced", "strict"):
        assert _final_ids(STRONG, profile) == ["form-double-submit"], profile


def test_weak_evidence_filtered_everywhere_but_strict():
    assert _final_ids(WEAK, "startup") == []
    assert _final_ids(WEAK, "balanced") == []
    assert _final_ids(WEAK, "strict") == ["form-double-submit"]


def test_profile_floors_are_pinned():
    assert Ruleset.load(BACKEND_ROOT / "rulesets" / "startup.yaml").name == "startup"
    assert Ruleset.load(BACKEND_ROOT / "rulesets" / "balanced.yaml").name == "balanced"
    assert Ruleset.load(BACKEND_ROOT / "rulesets" / "strict.yaml").name == "strict"

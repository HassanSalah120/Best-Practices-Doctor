from pathlib import Path

from analysis.facts_builder import FactsBuilder
from core.ruleset import RuleConfig
from rules.php.test_coverage_ratio import TestCoverageRatioRule as CoverageRatioRule
from schemas.facts import ClassInfo, Facts
from schemas.project_type import ProjectInfo


def test_php_regex_fallback_runs_when_tree_sitter_is_unavailable(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source = tmp_path / "domain" / "Invoice.php"
    source.parent.mkdir(parents=True)
    source.write_text(
        "<?php\nnamespace Domain;\nclass Invoice { public function total(): int { return 1; } }\n",
        encoding="utf-8",
    )
    builder = FactsBuilder(ProjectInfo(root_path=str(tmp_path), type="php"))

    def disable_php_parser() -> None:
        builder._local.php_parser = None

    monkeypatch.setattr(builder, "_init_treesitter", disable_php_parser)
    facts = builder.build()

    assert any(item.name == "Invoice" for item in facts.classes)
    assert facts.analysis_stats["php_regex_fallback_files"] == 1
    assert facts.analysis_stats["processing_errors"] == 0


def test_php_regex_fallback_classifies_fqcn_framework_contracts_without_paths(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source = tmp_path / "domain" / "ProcessInvoice.php"
    source.parent.mkdir(parents=True)
    source.write_text(
        "<?php\nnamespace Domain;\n"
        "class ProcessInvoice extends \\Illuminate\\Database\\Eloquent\\Model "
        "implements \\Illuminate\\Contracts\\Queue\\ShouldQueue "
        "{ public function handle(): void {} }\n",
        encoding="utf-8",
    )
    builder = FactsBuilder(ProjectInfo(root_path=str(tmp_path), type="php"))
    monkeypatch.setattr(builder, "_init_treesitter", lambda: setattr(builder._local, "php_parser", None))

    facts = builder.build()

    assert any(item.name == "ProcessInvoice" for item in facts.models)
    assert any(item.name == "ProcessInvoice" for item in facts.jobs)


def test_js_regex_fallback_runs_when_tree_sitter_is_unavailable(
    tmp_path: Path,
    monkeypatch,
) -> None:
    source = tmp_path / "ui" / "Dashboard.tsx"
    source.parent.mkdir(parents=True)
    source.write_text(
        "export default function Dashboard() { return <main>Ready</main>; }\n",
        encoding="utf-8",
    )
    builder = FactsBuilder(ProjectInfo(root_path=str(tmp_path), type="react"))
    monkeypatch.setattr(builder, "_get_treesitter_js", lambda _extension: (None, None))

    facts = builder.build()

    assert any(item.name == "Dashboard" for item in facts.react_components)
    assert facts.analysis_stats["js_regex_fallback_files"] == 1
    assert facts.analysis_stats["processing_errors"] == 0


def test_test_density_fallback_uses_project_anchor_without_runtime_error(
    tmp_path: Path,
) -> None:
    (tmp_path / "composer.json").write_text("{}", encoding="utf-8")
    facts = Facts(
        project_path=str(tmp_path),
        models=[
            ClassInfo(
                name=f"Model{index}",
                fqcn=f"Domain\\Model{index}",
                file_path=f"domain/Model{index}.php",
                file_hash=str(index),
            )
            for index in range(20)
        ],
    )

    findings = CoverageRatioRule(RuleConfig()).analyze(facts)

    assert len(findings) == 1
    assert findings[0].file == "composer.json"

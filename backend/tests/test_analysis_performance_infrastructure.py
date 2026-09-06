from __future__ import annotations

import time
from pathlib import Path

import core.project_inventory as project_inventory
from analysis.facts_builder import FactsBuilder
from analysis.metrics_analyzer import MetricsAnalyzer
from core.ast_cache import ASTCacheManager, CachedAST
from core.detector import ProjectDetector
from core.incremental import IncrementalScanManager
from core.pipeline.cache_signatures import (
    implementation_signature,
    source_tree_signature,
    stable_signature,
)
from core.pipeline.stage_cache import StageCacheManager
from core.rule_engine import ALL_RULES, RuleEngine
from core.ruleset import RuleConfig, Ruleset
from core.source_store import SourceFileStore, read_text_cached
from rules.base import Rule
from rules.laravel._inertia_helpers import index_routes_by_controller_method
from schemas.facts import ClassInfo, Facts, RouteInfo
from schemas.finding import Category


def _ruleset_with_enabled(*rule_ids: str) -> Ruleset:
    rules = {rule_id: RuleConfig(enabled=False) for rule_id in ALL_RULES}
    for rule_id in rule_ids:
        rules[rule_id] = RuleConfig(enabled=True)
    return Ruleset(rules=rules, name="performance-test")


def test_detector_and_facts_builder_share_one_project_walk(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "Controller.php").write_text("<?php class Controller {}", encoding="utf-8")
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "App.tsx").write_text("export const App = () => <main />;", encoding="utf-8")
    (tmp_path / "package.json").write_text('{"dependencies":{"react":"^19"}}', encoding="utf-8")

    real_walk = project_inventory.os.walk
    calls = 0

    def counting_walk(*args, **kwargs):
        nonlocal calls
        calls += 1
        return real_walk(*args, **kwargs)

    monkeypatch.setattr(project_inventory.os, "walk", counting_walk)

    info = ProjectDetector(tmp_path).detect()
    facts = FactsBuilder(info).build()

    assert calls == 1
    assert set(info.discovered_files) >= {"app/Controller.php", "src/App.tsx", "package.json"}
    assert facts.analysis_stats["inventory_files"] == len(info.discovered_files)


def test_rule_engine_reads_each_matching_source_once(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "routes.php").write_text(
        "<?php\nRoute::get('/health', fn () => 'ok');\nLog::debug('trace');\n",
        encoding="utf-8",
    )
    (tmp_path / "frontend").mkdir()
    ts_files = []
    for index in range(25):
        rel_path = f"frontend/Component{index}.tsx"
        (tmp_path / rel_path).write_text("export const C = () => <div />;", encoding="utf-8")
        ts_files.append(rel_path)

    facts = Facts(project_path=str(tmp_path), files=["app/routes.php", *ts_files])
    result = RuleEngine(
        _ruleset_with_enabled("no-closure-routes", "no-log-debug-in-app"),
    ).run(facts, project_type="laravel_api")

    source_stats = result.analysis_stats["source_store"]
    assert source_stats["candidate_files"] == 26
    assert source_stats["disk_reads"] == 1
    assert source_stats["cache_hits"] >= 1
    assert result.analysis_stats["regex_rule_file_pairs"] == 2


def test_rule_engine_reuses_source_text_from_facts_phase(tmp_path: Path) -> None:
    (tmp_path / "app").mkdir()
    source = tmp_path / "app" / "routes.php"
    source.write_text(
        "<?php\nRoute::get('/health', fn () => 'ok');\nLog::debug('trace');\n",
        encoding="utf-8",
    )
    facts = FactsBuilder(ProjectDetector(tmp_path).detect()).build()

    result = RuleEngine(
        _ruleset_with_enabled("no-closure-routes", "no-log-debug-in-app"),
    ).run(facts, project_type="laravel_api")

    source_stats = result.analysis_stats["source_store"]
    assert source_stats["shared_cache_hits"] >= 1
    assert source_stats["disk_reads"] == 0
    assert source_stats["bytes_served"] > 0


def test_migration_sidecar_reuses_semantically_detected_primary_source(tmp_path: Path) -> None:
    (tmp_path / "domain").mkdir()
    (tmp_path / "domain" / "CreateWidgets.php").write_text(
        """<?php
use Illuminate\\Database\\Migrations\\Migration;
use Illuminate\\Database\\Schema\\Blueprint;
use Illuminate\\Support\\Facades\\Schema;

return new class extends Migration {
    public function up(): void {
        Schema::create('widgets', function (Blueprint $table) {
            $table->id();
        });
    }
};
""",
        encoding="utf-8",
    )

    facts = FactsBuilder(ProjectDetector(tmp_path).detect()).build()

    assert facts.analysis_stats["migration_candidates"] == 1
    assert facts.analysis_stats["migration_primary_reuse"] == 1
    assert facts.analysis_stats["migration_sidecar_reads"] == 0
    assert any(change.table_name == "widgets" for change in facts.migration_table_changes)


def test_migration_sidecar_does_not_reread_unrelated_ignored_php(tmp_path: Path) -> None:
    (tmp_path / "database" / "migrations").mkdir(parents=True)
    (tmp_path / "database" / "migrations" / "create_widgets.php").write_text(
        """<?php
use Illuminate\\Database\\Migrations\\Migration;
use Illuminate\\Support\\Facades\\Schema;
return new class extends Migration {
    public function up(): void { Schema::create('widgets', function ($table) { $table->id(); }); }
};
""",
        encoding="utf-8",
    )
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "LargeFixture.php").write_text(
        "<?php\n" + ("// fixture\n" * 200),
        encoding="utf-8",
    )

    facts = FactsBuilder(ProjectDetector(tmp_path).detect()).build()

    assert facts.analysis_stats["migration_sidecar_reads"] == 1
    assert any(change.table_name == "widgets" for change in facts.migration_table_changes)


def test_effective_ruleset_signature_changes_with_thresholds() -> None:
    first = Ruleset(rules={"long-method": RuleConfig(enabled=True, thresholds={"max_loc": 40})})
    second = Ruleset(rules={"long-method": RuleConfig(enabled=True, thresholds={"max_loc": 80})})

    assert stable_signature(first) != stable_signature(second)


def test_cache_signatures_distinguish_functions_and_helper_source_trees(tmp_path: Path) -> None:
    assert implementation_signature([stable_signature]) != implementation_signature([source_tree_signature])
    package = tmp_path / "rules"
    package.mkdir()
    helper = package / "_helpers.py"
    helper.write_text("VALUE = 1\n", encoding="utf-8")
    first = source_tree_signature(package)
    helper.write_text("VALUE = 2\n", encoding="utf-8")

    assert source_tree_signature(package) != first


def test_ruleset_yaml_cache_invalidates_when_file_changes(tmp_path: Path) -> None:
    path = tmp_path / "ruleset.yaml"
    path.write_text("name: first\nrules: {}\n", encoding="utf-8")
    first = Ruleset.load(path)
    path.write_text("name: second-profile\nrules: {}\n", encoding="utf-8")
    second = Ruleset.load(path)

    assert first.name == "first"
    assert second.name == "second-profile"


def test_metrics_parser_reads_multi_method_php_file_once(tmp_path: Path) -> None:
    source = tmp_path / "Service.php"
    source.write_text(
        """<?php
class Service {
    public function first(bool $ok) { if ($ok) { return 1; } return 0; }
    public function second(array $rows) { foreach ($rows as $row) { echo $row; } }
}
""",
        encoding="utf-8",
    )
    facts = FactsBuilder(ProjectDetector(tmp_path).detect()).build()

    MetricsAnalyzer().analyze(facts)

    stats = facts.analysis_stats["metrics"]
    assert stats["method_count"] == 2
    assert stats["complexity_file_reads"] == 1
    assert stats["complexity_cache_hits"] == 1


def test_metrics_skip_generated_manifests_but_keep_style_sources(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3}', encoding="utf-8")
    (tmp_path / "app.css").write_text(".button { padding: 1rem; }", encoding="utf-8")
    facts = FactsBuilder(ProjectDetector(tmp_path).detect()).build()
    analyzer = MetricsAnalyzer()

    analyzer.analyze(facts)

    assert "app.css" in analyzer.file_metrics
    assert "package-lock.json" not in analyzer.file_metrics


def test_stage_manifest_prunes_nested_generated_directories(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(tmp_path / "app-data"))
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "src" / "App.tsx").write_text("export const App = () => null;", encoding="utf-8")
    generated = project / "packages" / "ui" / "node_modules" / "lib"
    generated.mkdir(parents=True)
    for index in range(20):
        (generated / f"generated-{index}.js").write_text("generated", encoding="utf-8")

    manager = StageCacheManager(str(project))
    manager.compute_manifest_hash()

    assert manager.get_stats()["manifest"]["files_hashed"] == 1


def test_stage_manifest_keeps_environment_files_for_correct_invalidation(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(tmp_path / "app-data"))
    project = tmp_path / "project"
    project.mkdir()
    (project / ".env").write_text("APP_DEBUG=false\n", encoding="utf-8")

    manager = StageCacheManager(str(project))

    assert manager.get_project_inventory() == [".env"]


def test_facts_inventory_includes_styles_environment_and_deployment_text(tmp_path: Path) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.css").write_text(".button { padding: 11px; }", encoding="utf-8")
    (tmp_path / ".env.example").write_text("APP_DEBUG=false\n", encoding="utf-8")
    (tmp_path / ".env").write_text("APP_DEBUG=true\nAPP_KEY=local-secret\n", encoding="utf-8")
    (tmp_path / "render.yaml").write_text("services: []\n", encoding="utf-8")

    facts = FactsBuilder(ProjectDetector(tmp_path).detect()).build()

    assert {"src/app.css", ".env.example", "render.yaml"}.issubset(set(facts.files))
    assert ".env" not in facts.files


def test_source_store_indexes_semantic_env_extensions_and_rejects_non_inventory(tmp_path: Path) -> None:
    (tmp_path / ".env.production").write_text("APP_DEBUG=false\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("APP_DEBUG=false\n", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("not inventoried", encoding="utf-8")
    store = SourceFileStore(str(tmp_path), [".env.production", ".env.example"])

    assert store.paths_for_extensions({".env"}) == [".env.production", ".env.example"]
    assert store.read("secret.txt") == ""
    assert store.stats()["rejected_paths"] == 1


def test_route_target_index_scales_by_resolving_each_route_once() -> None:
    facts = Facts(project_path=".")
    target_file = "app/Http/Controllers/PatientController.php"
    facts.classes = [
        ClassInfo(
            name="PatientController",
            fqcn="App\\Http\\Controllers\\PatientController",
            file_path=target_file,
            file_hash="target",
        ),
        *[
            ClassInfo(
                name=f"Decoy{index}Controller",
                fqcn=f"Modules\\Decoy{index}\\Decoy{index}Controller",
                file_path=f"modules/Decoy{index}/Decoy{index}Controller.php",
                file_hash=f"decoy-{index}",
            )
            for index in range(1_000)
        ],
    ]
    facts.routes = [
        RouteInfo(
            method="GET",
            uri=f"/patients/{{patient}}/section-{index}",
            controller="App\\Http\\Controllers\\PatientController",
            action=f"showSection{index}",
            middleware=["web", "auth"],
            file_path="routes/web.php",
        )
        for index in range(500)
    ]

    indexed = index_routes_by_controller_method(facts)

    assert len(indexed) == 500
    assert indexed[(target_file.lower(), "showsection499")][0].uri.endswith("section-499")


def test_rule_engine_emits_active_rule_heartbeats() -> None:
    class SlowRule(Rule):
        id = "slow-heartbeat-fixture"
        name = "Slow heartbeat fixture"
        description = "Test-only blocking rule"
        category = Category.MAINTAINABILITY

        def analyze(self, facts, metrics=None):
            time.sleep(1.1)
            return []

    engine = RuleEngine(Ruleset(rules={}, name="heartbeat-test"))
    engine.rules = [SlowRule(RuleConfig(enabled=True))]
    updates: list[tuple[int, int, str | None]] = []

    engine.run(
        Facts(project_path="."),
        progress_callback=lambda _fraction, done, total, detail: updates.append(
            (done, total, detail),
        ),
    )

    assert any(
        done == 0
        and total == 1
        and detail is not None
        and "slow-heartbeat-fixture" in detail
        for done, total, detail in updates
    )


def test_cross_file_text_cache_invalidates_when_source_version_changes(tmp_path: Path) -> None:
    source = tmp_path / "config.php"
    source.write_text("first", encoding="utf-8")

    assert read_text_cached(source) == "first"
    assert read_text_cached(source) == "first"

    source.write_text("second-version", encoding="utf-8")

    assert read_text_cached(source) == "second-version"


def test_cross_file_text_cache_strips_utf8_bom(tmp_path: Path) -> None:
    source = tmp_path / "entry.tsx"
    source.write_bytes(b"\xef\xbb\xbfexport default function App() { return null; }\n")

    assert read_text_cached(source).startswith("export default")


def test_file_cap_samples_across_project_areas(tmp_path: Path) -> None:
    for area in ("alpha", "omega"):
        (tmp_path / area).mkdir()
        for index in range(4):
            (tmp_path / area / f"File{index}.php").write_text("<?php class Example {}", encoding="utf-8")

    facts = FactsBuilder(ProjectDetector(tmp_path).detect(), max_files=4).build()

    assert any(path.startswith("alpha/") for path in facts.files)
    assert any(path.startswith("omega/") for path in facts.files)
    assert facts.analysis_stats["files_truncated"] == 4
    assert facts.analysis_stats["file_cap_strategy"] == "round_robin_by_project_area"


def test_react_detection_uses_source_evidence_in_plain_js_files(tmp_path: Path) -> None:
    (tmp_path / "client").mkdir()
    (tmp_path / "client" / "application.js").write_text(
        "import { useState } from 'react'; export function Application() { useState(0); return null; }",
        encoding="utf-8",
    )

    assert ProjectDetector(tmp_path).detect().has_react_components is True


def test_js_ast_does_not_treat_pascal_case_data_helpers_as_components(tmp_path: Path) -> None:
    source = tmp_path / "client.tsx"
    source.write_text(
        "export function ParsePayload() { return { ok: true }; }\n"
        "export function Dashboard() { return <main>Ready</main>; }\n",
        encoding="utf-8",
    )

    facts = FactsBuilder(ProjectDetector(tmp_path).detect()).build()

    names = {component.name for component in facts.react_components}
    assert "Dashboard" in names
    assert "ParsePayload" not in names
    assert facts.analysis_stats.get("js_regex_fallback_files", 0) == 0


def test_detector_collects_frontend_features_across_workspace_manifests(tmp_path: Path) -> None:
    (tmp_path / "apps" / "web").mkdir(parents=True)
    (tmp_path / "packages" / "styles").mkdir(parents=True)
    (tmp_path / "apps" / "web" / "package.json").write_text(
        '{"dependencies":{"react":"^19"}}',
        encoding="utf-8",
    )
    (tmp_path / "packages" / "styles" / "package.json").write_text(
        '{"devDependencies":{"tailwindcss":"^4","typescript":"^5"}}',
        encoding="utf-8",
    )

    info = ProjectDetector(tmp_path).detect()

    assert {"react", "tailwind", "typescript"}.issubset(set(info.features))
    assert {"react", "tailwindcss", "typescript"}.issubset(set(info.npm_packages))


def test_ast_cache_uses_tsx_grammar_for_tsx_files() -> None:
    assert ASTCacheManager.LANGUAGE_MAP[".tsx"] == "tsx"


def test_ast_cache_stats_support_diskcache_mapping(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(tmp_path / "app-data"))
    with ASTCacheManager(tmp_path) as manager:
        manager.cache["resources/js/Page.tsx"] = CachedAST(
            path="resources/js/Page.tsx",
            language="tsx",
            content_hash="abc",
            tree_bytes=b"export default function Page() {}",
            parse_time_ms=3.5,
        )
        stats = manager.get_stats()

    assert stats["total_files"] == 1
    assert stats["by_language"] == {"tsx": 1}
    assert stats["total_parse_time_ms"] == 3.5


def test_incremental_manifest_fast_paths_unchanged_files_and_removes_deleted(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.setenv("BPD_APP_DATA_DIR", str(tmp_path / "app-data"))
    project = tmp_path / "project"
    project.mkdir()
    (project / "keep.php").write_text("<?php", encoding="utf-8")
    (project / "remove.php").write_text("<?php", encoding="utf-8")
    manager = IncrementalScanManager(project)
    manager.update_manifest(["keep.php", "remove.php"])

    changes = manager.detect_changes(["keep.php", "remove.php"])

    assert changes["unchanged"] == ["keep.php", "remove.php"]
    assert manager.last_detection_stats["content_hashes"] == 0

    (project / "remove.php").unlink()
    manager.update_manifest(["keep.php"])

    assert set(manager.manifest.files) == {"keep.php"}

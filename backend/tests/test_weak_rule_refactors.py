from __future__ import annotations

from pathlib import Path

from core.ruleset import RuleConfig
from rules.devops.app_debug_not_false_in_production import AppDebugNotFalseInProductionRule
from rules.devops.ci_cd_hardening_missing import CiCdHardeningMissingRule
from rules.devops.env_example_missing_or_out_of_sync import EnvExampleMissingOrOutOfSyncRule
from rules.laravel.cookie_samesite_missing import CookieSameSiteMissingRule
from rules.laravel.missing_https_enforcement import MissingHttpsEnforcementRule
from rules.php.bulk_insert_missing import BulkInsertMissingRule
from rules.react.input_debounce_missing import InputDebounceMissingRule
from rules.react.missing_list_virtualization import MissingListVirtualizationRule
from rules.react.missing_route_code_splitting import MissingRouteCodeSplittingRule
from rules.react.unsafe_async_handler_without_guard import UnsafeAsyncHandlerWithoutGuardRule
from rules.react.vite_chunk_config_missing import ViteChunkConfigMissingRule
from schemas.facts import Facts


def _facts(root: Path, files: list[str] | None = None) -> Facts:
    return Facts(project_path=str(root), files=files or [])


def test_env_example_is_not_treated_as_production_debug_state(tmp_path: Path) -> None:
    (tmp_path / "artisan").write_text("", encoding="utf-8")
    (tmp_path / ".env.example").write_text("APP_DEBUG=true\nAPP_ENV=local\n", encoding="utf-8")
    facts = _facts(tmp_path, ["artisan", ".env.example"])
    rule = AppDebugNotFalseInProductionRule(RuleConfig())
    assert rule.analyze(facts) == []

    (tmp_path / ".env.production").write_text("APP_DEBUG=true\n", encoding="utf-8")
    facts.files.append(".env.production")
    findings = rule.analyze(facts)
    assert len(findings) == 1
    assert findings[0].file == ".env.production"


def test_env_example_compares_code_requirements_not_private_env(tmp_path: Path) -> None:
    (tmp_path / "artisan").write_text("", encoding="utf-8")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "services.php").write_text("<?php return ['key' => env('PAYMENT_SECRET')];", encoding="utf-8")
    (tmp_path / ".env").write_text("LOCAL_EDITOR_FLAG=1\n", encoding="utf-8")
    (tmp_path / ".env.example").write_text("APP_ENV=local\n", encoding="utf-8")
    facts = _facts(tmp_path, ["artisan", "config/services.php", ".env", ".env.example"])
    findings = EnvExampleMissingOrOutOfSyncRule(RuleConfig()).analyze(facts)
    assert len(findings) == 1
    assert findings[0].metadata["missing_keys"] == ["PAYMENT_SECRET"]


def test_list_virtualization_requires_explicit_large_bound_and_scroll_context() -> None:
    facts = Facts(project_path=".")
    rule = MissingListVirtualizationRule(RuleConfig())
    ordinary = "export const List = ({ users }) => <div>{users.map(u => <Row user={u}/>)}</div>"
    assert rule.analyze_regex("src/Anything.tsx", ordinary, facts) == []

    large = "const users = Array.from({ length: 500 }); export const List = () => <div className='overflow-y-auto'>{users.map(u => <Row user={u}/>)}</div>"
    assert len(rule.analyze_regex("src/Anything.tsx", large, facts)) == 1


def test_input_debounce_distinguishes_local_filter_from_network_request() -> None:
    facts = Facts(project_path=".")
    rule = InputDebounceMissingRule(RuleConfig())
    local = "<input onChange={e => setRows(rows.filter(row => row.name.includes(e.target.value)))} />"
    assert rule.analyze_regex("src/Search.tsx", local, facts) == []
    remote = "<input onChange={e => fetch('/search?q=' + e.target.value)} />"
    assert len(rule.analyze_regex("src/Search.tsx", remote, facts)) == 1


def test_route_splitting_uses_router_wiring_not_file_name() -> None:
    facts = Facts(project_path=".")
    rule = MissingRouteCodeSplittingRule(RuleConfig())
    imports = "\n".join(f"import Page{i} from './feature{i}';" for i in range(8))
    routes = "\n".join(f"<Route path='/{i}' element={{<Page{i}/>}} />" for i in range(8))
    content = f"{imports}\nexport const Shell = () => <Routes>{routes}</Routes>"
    assert len(rule.analyze_regex("src/navigation.tsx", content, facts)) == 1


def test_async_guard_rule_ignores_reads_and_handles_nested_mutation_body() -> None:
    facts = Facts(project_path=".")
    rule = UnsafeAsyncHandlerWithoutGuardRule(RuleConfig())
    refresh = "const handleRefresh = async () => { await api.get('/items'); }; return <button onClick={handleRefresh}/>;"
    assert rule.analyze_regex("src/Toolbar.tsx", refresh, facts) == []
    save = "const handleSave = async () => { if (valid) { await api.post('/items'); } }; return <button onClick={handleSave}/>;"
    assert len(rule.analyze_regex("src/Form.tsx", save, facts)) == 1


def test_https_rule_requires_direct_insecure_production_evidence(tmp_path: Path) -> None:
    facts = _facts(tmp_path, ["app/Providers/AppServiceProvider.php"])
    assert MissingHttpsEnforcementRule(RuleConfig()).analyze(facts) == []
    (tmp_path / ".env.production").write_text("APP_URL=http://example.com\n", encoding="utf-8")
    facts.files.append(".env.production")
    assert len(MissingHttpsEnforcementRule(RuleConfig()).analyze(facts)) == 1


def test_cookie_samesite_absence_and_secure_none_are_not_findings() -> None:
    facts = Facts(project_path=".")
    rule = CookieSameSiteMissingRule(RuleConfig())
    assert rule.analyze_regex("config/session.php", "<?php return [];", facts) == []
    secure_none = "'secure' => true,\n'same_site' => 'none',"
    assert rule.analyze_regex("config/session.php", secure_none, facts) == []
    assert len(rule.analyze_regex("config/session.php", "'secure' => false,\n'same_site' => 'none',", facts)) == 1
    relocated = """
    'driver' => env('SESSION_DRIVER', 'database'),
    'lifetime' => env('SESSION_LIFETIME', 120),
    'cookie' => env('SESSION_COOKIE', 'app_session'),
    'secure' => false,
    'same_site' => 'none',
    """
    assert len(rule.analyze_regex("foundation/runtime/browser-state.php", relocated, facts)) == 1


def test_bulk_insert_rule_never_recommends_bypassing_eloquent_events() -> None:
    facts = Facts(project_path=".")
    rule = BulkInsertMissingRule(RuleConfig())
    eloquent = "function importUsers($rows) { foreach ($rows as $row) { User::create($row); } }"
    assert rule.analyze_regex("app/Jobs/ImportUsers.php", eloquent, facts) == []
    low_level = "function importUsers($rows) { foreach ($rows as $row) { DB::table('users')->insert($row); } }"
    assert len(rule.analyze_regex("app/Jobs/ImportUsers.php", low_level, facts)) == 1


def test_vite_rule_does_not_require_manual_chunks() -> None:
    facts = Facts(project_path=".", npm_packages={f"package-{i}": "1" for i in range(30)})
    content = "export default defineConfig({ build: { rollupOptions: { output: {} } } })"
    assert ViteChunkConfigMissingRule(RuleConfig()).analyze_regex("vite.config.ts", content, facts) == []


def test_ci_gates_are_aggregated_across_workflows(tmp_path: Path) -> None:
    workflow_dir = tmp_path / ".github" / "workflows"
    workflow_dir.mkdir(parents=True)
    (workflow_dir / "tests.yml").write_text("run: phpunit\nrun: phpstan\n", encoding="utf-8")
    (workflow_dir / "deploy.yml").write_text("run: kubectl apply -f deploy.yml\n", encoding="utf-8")
    facts = _facts(tmp_path, [".github/workflows/tests.yml", ".github/workflows/deploy.yml"])
    assert CiCdHardeningMissingRule(RuleConfig()).analyze(facts) == []

    (workflow_dir / "tests.yml").write_text("run: echo no checks\n", encoding="utf-8")
    assert len(CiCdHardeningMissingRule(RuleConfig()).analyze(facts)) == 1

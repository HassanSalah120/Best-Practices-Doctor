from __future__ import annotations

from pathlib import Path

from core.ruleset import RuleConfig
from core.semantic_tokens import contains_concept
from core.source_scopes import shares_function_scope
from rules.devops.env_example_missing_or_out_of_sync import EnvExampleMissingOrOutOfSyncRule
from rules.devops.storage_paths_not_in_gitignore import StoragePathsNotInGitignoreRule
from rules.laravel.path_traversal_file_access import PathTraversalFileAccessRule
from rules.laravel.inertia_api_route_returns_inertia import InertiaApiRouteReturnsInertiaRule
from rules.laravel.inertia_route_returns_json_response import InertiaRouteReturnsJsonResponseRule
from rules.laravel.authorization_missing_on_sensitive_reads import AuthorizationMissingOnSensitiveReadsRule
from rules.laravel.api_endpoint_missing_idempotency_key import ApiEndpointMissingIdempotencyKeyRule
from rules.laravel.missing_rate_limiting import MissingRateLimitingRule
from rules.laravel.registration_missing_registered_event import RegistrationMissingRegisteredEventRule
from rules.laravel.test_no_database_trait import TestNoDatabaseTraitRule
from rules.laravel.sensitive_routes_missing_verified_middleware import SensitiveRoutesMissingVerifiedMiddlewareRule
from rules.laravel.ssrf_risk_http_client import SsrfRiskHttpClientRule
from rules.laravel.unsafe_csp_policy import UnsafeCspPolicyRule
from rules.laravel.upload_size_limit_missing import UploadSizeLimitMissingRule
from rules.laravel.weak_password_policy_validation import WeakPasswordPolicyValidationRule
from rules.php.complexity import HighComplexityRule
from rules.php.god_class import GodClassRule
from rules.php.high_coupling_class import HighCouplingClassRule
from rules.php.long_method import LongMethodRule
from rules.php.sql_injection_risk import SqlInjectionRiskRule
from rules.react.missing_empty_state import MissingEmptyStateRule
from rules.react.client_side_auth_only import ClientSideAuthOnlyRule
from rules.react.no_array_index_key import NoArrayIndexKeyRule
from schemas.facts import ClassInfo, Facts, MethodInfo, QueryUsage, RouteInfo
from schemas.metrics import MethodMetrics


def test_semantic_concepts_do_not_use_arbitrary_substrings() -> None:
    assert contains_concept("AccountSettingsController", ("account",))
    assert not contains_concept("AccountingReportController", ("account",))
    assert not contains_concept("AuthorPreferences", ("auth", "token"))
    assert contains_concept("GitHubWebhookController", ("github", "webhook"))


def test_scope_matching_does_not_connect_unrelated_functions() -> None:
    php = "function first() { $url = request('url'); } function second() { fetch($url); }"
    first = php.index("$url")
    second = php.rindex("$url")
    assert not shares_function_scope(php, first, second, language="php")

    js = "const source = value => { const next = value; }; const sink = next => { location.assign(next); };"
    assert not shares_function_scope(js, js.index("next"), js.rindex("next"), language="js")


def test_registered_event_is_not_required_without_a_verification_workflow() -> None:
    content = """<?php
class OnboardingController {
    public function store() { return User::create(['email' => request('email')]); }
}
"""
    facts = Facts(
        project_path=".",
        routes=[
            RouteInfo(
                method="POST",
                uri="/join",
                controller="OnboardingController",
                action="store",
                middleware=["web", "guest"],
                file_path="modules/identity/endpoints.php",
            ),
        ],
    )
    rule = RegistrationMissingRegisteredEventRule(RuleConfig())
    assert rule.analyze_regex("modules/identity/OnboardingController.php", content, facts) == []

    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/account",
            middleware=["web", "auth", "verified"],
            file_path="modules/identity/endpoints.php",
        ),
    )
    assert len(rule.analyze_regex("modules/identity/OnboardingController.php", content, facts)) == 1


def test_idempotency_rule_requires_mapped_high_retry_api_intent() -> None:
    content = """<?php
class UserController {
    public function store(Request $request) { return User::create($request->validated()); }
}
"""
    route = RouteInfo(
        method="POST",
        uri="/api/users",
        controller="UserController",
        action="store",
        middleware=["api"],
        file_path="modules/api/endpoints.php",
    )
    rule = ApiEndpointMissingIdempotencyKeyRule(RuleConfig())
    facts = Facts(project_path=".", routes=[route])
    assert rule.analyze_regex("modules/users/UserController.php", content, facts) == []

    facts.routes[0].uri = "/api/payments"
    assert len(rule.analyze_regex("modules/users/UserController.php", content, facts)) == 1

    facts.routes[0].middleware.append("App\\Http\\Middleware\\EnsureIdempotency")
    assert rule.analyze_regex("modules/users/UserController.php", content, facts) == []


def test_idempotency_rule_disambiguates_same_named_controllers_by_fqcn() -> None:
    content = """<?php
    class CheckoutController {
        public function store(Request $request) { return Payment::create($request->validated()); }
    }
    """
    api_file = "modules/Api/CheckoutController.php"
    web_file = "modules/Web/CheckoutController.php"
    api_controller = ClassInfo(
        name="CheckoutController",
        fqcn="Modules\\Api\\CheckoutController",
        file_path=api_file,
        file_hash="api",
    )
    web_controller = ClassInfo(
        name="CheckoutController",
        fqcn="Modules\\Web\\CheckoutController",
        file_path=web_file,
        file_hash="web",
    )
    facts = Facts(
        project_path=".",
        classes=[api_controller, web_controller],
        controllers=[api_controller, web_controller],
        routes=[
            RouteInfo(
                method="POST",
                uri="/api/payments",
                controller="Modules\\Api\\CheckoutController",
                action="store",
                middleware=["api"],
                file_path="modules/Api/routes.php",
            ),
        ],
    )
    rule = ApiEndpointMissingIdempotencyKeyRule(RuleConfig())

    assert rule.analyze_regex(web_file, content, facts) == []
    assert len(rule.analyze_regex(api_file, content, facts)) == 1


def test_database_test_isolation_can_be_inherited_from_a_custom_base(tmp_path: Path) -> None:
    base = tmp_path / "quality" / "Support" / "DatabaseTestCase.php"
    base.parent.mkdir(parents=True)
    base.write_text(
        "<?php abstract class DatabaseTestCase extends TestCase { use RefreshDatabase; }",
        encoding="utf-8",
    )
    facts = Facts(
        project_path=str(tmp_path),
        files=["quality/Support/DatabaseTestCase.php"],
        test_files=["quality/Feature/UserPersistenceSpec.php"],
    )
    content = "<?php class UserPersistenceSpec extends DatabaseTestCase { function test_it() { User::create([]); } }"
    assert TestNoDatabaseTraitRule(RuleConfig()).analyze_regex(
        "quality/Feature/UserPersistenceSpec.php",
        content,
        facts,
    ) == []

def test_rate_limit_rule_respects_fqcn_inherited_throttle_and_profile_gate() -> None:
    route = RouteInfo(
        method="POST",
        uri="/forgot-password",
        controller="PasswordController",
        action="store",
        middleware=["Illuminate\\Routing\\Middleware\\ThrottleRequests:login"],
        file_path="modules/identity/endpoints.php",
    )
    facts = Facts(project_path=".", routes=[route])
    rule = MissingRateLimitingRule(
        RuleConfig(thresholds={"require_public_surface_capability": True}),
    )
    assert rule.analyze(facts) == []


def _inertia_controller_facts(*, route_action: str, api: bool) -> Facts:
    controller = _class(
        "InventoryController",
        "App\\Features\\Inventory",
        "modules/inventory/InventoryController.php",
    )
    facts = Facts(
        project_path=".",
        classes=[controller],
        routes=[
            RouteInfo(
                method="GET",
                uri="/api/inventory" if api else "/inventory",
                name="inventory.index",
                controller="InventoryController",
                action=route_action,
                middleware=["api"] if api else ["web", "auth"],
                file_path="modules/inventory/endpoints.php",
            ),
        ],
    )
    facts.project_context.project_type = "laravel_inertia_react"
    return facts


def test_api_inertia_rule_correlates_the_exact_controller_method() -> None:
    content = """<?php
class InventoryController {
    public function index() { return response()->json(['ok' => true]); }
    public function page() { return Inertia::render('Inventory/Index'); }
}
"""
    rule = InertiaApiRouteReturnsInertiaRule(RuleConfig())
    assert rule.analyze_regex(
        "modules/inventory/InventoryController.php",
        content,
        _inertia_controller_facts(route_action="index", api=True),
    ) == []
    assert len(
        rule.analyze_regex(
            "modules/inventory/InventoryController.php",
            content,
            _inertia_controller_facts(route_action="page", api=True),
        ),
    ) == 1


def test_web_json_rule_only_checks_page_navigation_method() -> None:
    content = """<?php
class InventoryController {
    public function index() { return Inertia::render('Inventory/Index'); }
    public function options() { return response()->json(['options' => []]); }
}
"""
    rule = InertiaRouteReturnsJsonResponseRule(RuleConfig())
    assert rule.analyze_regex(
        "modules/inventory/InventoryController.php",
        content,
        _inertia_controller_facts(route_action="index", api=False),
    ) == []

    json_page = content.replace(
        "return Inertia::render('Inventory/Index');",
        "return response()->json(['items' => []]);",
    )
    assert len(
        rule.analyze_regex(
            "modules/inventory/InventoryController.php",
            json_page,
            _inertia_controller_facts(route_action="index", api=False),
        ),
    ) == 1


def _class(name: str, namespace: str, file_path: str | None = None, **kwargs) -> ClassInfo:
    relative_namespace = namespace.removeprefix("App\\").replace("\\", "/")
    return ClassInfo(
        name=name,
        fqcn=f"{namespace}\\{name}",
        file_path=file_path or f"app/{relative_namespace}/{name}.php",
        file_hash=name.lower(),
        line_start=1,
        line_end=250,
        **kwargs,
    )


def test_sensitive_read_rule_ignores_substrings_and_accepts_ownership_scopes() -> None:
    controller = _class(
        "AccountingController",
        "App\\Reporting",
        "modules/reporting/AccountingController.php",
    )
    method = MethodInfo(
        name="show",
        class_name=controller.name,
        class_fqcn=controller.fqcn,
        file_path=controller.file_path,
        file_hash="accounting",
        line_start=10,
        line_end=20,
        call_sites=["Ledger::query()->findOrFail($id)"],
    )
    query = QueryUsage(
        file_path=controller.file_path,
        line_number=12,
        method_name="show",
        model="Ledger",
        method_chain="query->findorfail",
    )
    route = RouteInfo(
        method="GET",
        uri="/accounting/{ledger}",
        controller=controller.name,
        action="show",
        middleware=["web", "auth"],
        file_path="modules/reporting/endpoints.php",
    )
    facts = Facts(
        project_path=".",
        classes=[controller],
        controllers=[controller],
        methods=[method],
        queries=[query],
        routes=[route],
    )
    rule = AuthorizationMissingOnSensitiveReadsRule(RuleConfig())
    assert rule.analyze(facts) == []

    facts.routes[0].uri = "/patients/{patient}/invoice"
    facts.methods[0].call_sites = [
        "Invoice::query()->where('user_id', auth()->id())->findOrFail($id)",
    ]
    facts.queries[0].model = "Invoice"
    assert rule.analyze(facts) == []


def test_csp_follows_private_helper_reachability_across_methods() -> None:
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    development_only = """
class Headers {
    public function apply() {
        if (app()->environment('local', 'development')) {
            return $this->developmentPolicy();
        }
        return $this->productionPolicy();
    }
    private function developmentPolicy(): string {
        return "script-src 'self' 'unsafe-inline' 'unsafe-eval'";
    }
    private function productionPolicy(): string { return "script-src 'self'"; }
}
"""
    assert rule.analyze_regex("app/Support/Headers.php", development_only, facts) == []

    production_reachable = development_only.replace(
        "return $this->productionPolicy();",
        "return $this->developmentPolicy();",
    )
    assert len(rule.analyze_regex("app/Support/Headers.php", production_reachable, facts)) == 1


def test_password_policy_uses_reference_graph_for_form_request_reachability() -> None:
    request = _class(
        "UpdateUserRequest",
        "App\\Http\\Requests\\Lms",
        "app/Http/Requests/Lms/UpdateUserRequest.php",
        extends="FormRequest",
    )
    content = "class UpdateUserRequest { function rules() { return ['password' => 'nullable|min:5']; } }"
    dormant = Facts(project_path=".", classes=[request], form_requests=[request])
    rule = WeakPasswordPolicyValidationRule(RuleConfig())
    assert rule.analyze_regex(request.file_path, content, dormant) == []

    controller = _class("UsersController", "App\\Http\\Controllers", "app/Http/Controllers/UsersController.php")
    active = Facts(project_path=".", classes=[request, controller], form_requests=[request])
    active.methods.append(
        MethodInfo(
            name="update",
            class_name=controller.name,
            class_fqcn=controller.fqcn,
            file_path=controller.file_path,
            file_hash="controller",
            parameters=["UpdateUserRequest $request"],
        ),
    )
    assert len(rule.analyze_regex(request.file_path, content, active)) == 1


def test_env_contract_ignores_explicit_defaults_and_optional_driver_slots(tmp_path: Path) -> None:
    (tmp_path / "artisan").write_text("", encoding="utf-8")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "services.php").write_text(
        """<?php return [
        'previous' => env('APP_PREVIOUS_KEYS', ''),
        'url' => env('DRIVER_URL'),
        'endpoint' => env('DRIVER_ENDPOINT'),
        'payment_key' => env('PAYMENT_SECRET'),
        // 'commented_key' => env('COMMENTED_SECRET'),
        'postmark' => ['key' => env('POSTMARK_API_KEY')],
        ];""",
        encoding="utf-8",
    )
    (tmp_path / "config" / "mail.php").write_text(
        """<?php return ['mailers' => [
        'log' => ['transport' => 'log'],
        'postmark' => ['transport' => 'postmark'],
        ]];""",
        encoding="utf-8",
    )
    (tmp_path / ".env.example").write_text("APP_ENV=local\nMAIL_MAILER=log\n", encoding="utf-8")
    facts = Facts(
        project_path=str(tmp_path),
        files=["artisan", "config/services.php", "config/mail.php", ".env.example"],
    )
    findings = EnvExampleMissingOrOutOfSyncRule(RuleConfig()).analyze(facts)
    assert len(findings) == 1
    assert findings[0].metadata["missing_keys"] == ["PAYMENT_SECRET"]


def test_env_contract_ignores_vite_builtin_base_url(tmp_path: Path) -> None:
    (tmp_path / "artisan").write_text("", encoding="utf-8")
    source = tmp_path / "resources" / "js" / "app.ts"
    source.parent.mkdir(parents=True)
    source.write_text("const base = import.meta.env.BASE_URL;", encoding="utf-8")
    (tmp_path / ".env.example").write_text("APP_ENV=local\n", encoding="utf-8")
    facts = Facts(
        project_path=str(tmp_path),
        files=["artisan", "resources/js/app.ts", ".env.example"],
    )

    assert EnvExampleMissingOrOutOfSyncRule(RuleConfig()).analyze(facts) == []


def test_storage_gitignore_contract_matches_its_documented_required_paths(tmp_path: Path) -> None:
    (tmp_path / "artisan").write_text("", encoding="utf-8")
    (tmp_path / "storage").mkdir()
    (tmp_path / "bootstrap" / "cache").mkdir(parents=True)
    (tmp_path / ".gitignore").write_text(
        "/storage/*.key\n/bootstrap/cache/\n",
        encoding="utf-8",
    )

    assert StoragePathsNotInGitignoreRule(RuleConfig()).analyze(Facts(project_path=str(tmp_path))) == []


def test_upload_limit_rule_does_not_treat_response_message_as_validation(tmp_path: Path) -> None:
    rule = UploadSizeLimitMissingRule(RuleConfig())
    content = """<?php
class WordImageController {
    public function upload(Request $request) {
        $request->validate(['image' => ['required', 'image', 'max:20480']]);
        return response()->json(['message' => 'Provide an image file or a URL.'], 422);
    }
}
"""

    assert rule.analyze_regex("app/Http/Controllers/WordImageController.php", content, Facts(project_path=".")) == []


def test_upload_limit_rule_still_flags_real_upload_rule_without_max() -> None:
    rule = UploadSizeLimitMissingRule(RuleConfig())
    content = "<?php $request->validate(['avatar' => ['required', 'image', 'mimes:jpeg,png']]);"

    assert len(rule.analyze_regex("app/Http/Controllers/AvatarController.php", content, Facts(project_path="."))) == 1


def test_path_traversal_taint_does_not_cross_php_method_scopes() -> None:
    rule = PathTraversalFileAccessRule(RuleConfig())
    content = """<?php
class Images {
    public function accept(Request $request) { $url = $request->input('url'); return $this->fetch($url); }
    private function fetch(string $url) { return file_get_contents($url); }
}
"""

    assert rule.analyze_regex("app/Http/Controllers/Images.php", content, Facts(project_path=".")) == []


def test_path_traversal_still_flags_same_scope_request_path() -> None:
    rule = PathTraversalFileAccessRule(RuleConfig())
    content = "<?php function show(Request $request) { $path = $request->input('path'); return file_get_contents($path); }"

    assert len(rule.analyze_regex("app/Http/Controllers/Files.php", content, Facts(project_path="."))) == 1


def test_remote_upload_url_is_ssrf_not_path_traversal() -> None:
    content = """<?php
class WordImageController {
    public function upload(Request $request) {
        $url = $request->input('url');
        $scheme = parse_url($url, PHP_URL_SCHEME);
        if (! in_array($scheme, ['http', 'https'], true)) abort(422);
        return $this->fetchRemoteImage($url);
    }
    private function fetchRemoteImage(string $url) {
        return file_get_contents($url);
    }
}
"""
    facts = Facts(project_path=".")

    assert PathTraversalFileAccessRule(RuleConfig()).analyze_regex("app/Http/Controllers/WordImageController.php", content, facts) == []
    assert len(SsrfRiskHttpClientRule(RuleConfig()).analyze_regex("app/Http/Controllers/WordImageController.php", content, facts)) == 1


def test_verified_middleware_rule_skips_profile_and_game_portal_routes() -> None:
    facts = Facts(
        project_path=".",
        routes=[
            RouteInfo(method="PATCH", uri="/profile", controller="ProfileController", action="update", middleware=["web", "auth"], file_path="routes/auth.php"),
            RouteInfo(method="GET", uri="/play", controller="PortalController", action="index", middleware=["web", "auth"], file_path="routes/web.php"),
            RouteInfo(method="GET", uri="/profile-picture/{user}", controller="ProfilePictureController", action="show", middleware=["web", "auth"], file_path="routes/web.php"),
        ],
    )

    assert SensitiveRoutesMissingVerifiedMiddlewareRule(RuleConfig()).analyze(facts) == []


def test_client_auth_rule_requires_a_mapped_unguarded_mutation() -> None:
    rule = ClientSideAuthOnlyRule(RuleConfig())
    facts = Facts(
        project_path=".",
        routes=[
            RouteInfo(method="POST", uri="/game/{session}/vote", name="game.vote", middleware=["web", "auth"]),
        ],
    )
    presentation = "const play = !(isAdmin && isAdminPage); return isAdmin && <Badge>Admin</Badge>;"
    protected_mutation = "return isAdmin && <button onClick={() => router.post(route('game.vote', session))}>Vote</button>;"

    assert rule.analyze_regex("resources/js/GameWinnerModal.tsx", presentation, facts) == []
    assert rule.analyze_regex("resources/js/CameraCard.tsx", protected_mutation, facts) == []


def test_sql_rule_traces_numeric_fragment_builder_to_exact_sink(tmp_path: Path) -> None:
    relative = "app/Services/BoardService.php"
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    safe_source = """<?php
public function update(array $rowLayout): void {
    $ids = Model::pluck('id')->map(fn ($id) => (int) $id)->all();
    $layout = array_values(array_map(fn ($value) => (int) $value, $rowLayout));
    $position = 0;
    $cases = ['CASE id'];
    foreach ($layout as $rowIndex => $cols) {
        for ($colIndex = 0; $colIndex < $cols; $colIndex++) {
            $id = $ids[$position];
            $cases[] = 'WHEN '.$id.' THEN '.($rowIndex + $colIndex + 1);
            $position++;
        }
    }
    $cases[] = 'ELSE row_index END';
    Model::query()->update(['row_index' => DB::raw(implode(' ', $cases))]);
}
"""
    path.write_text(safe_source, encoding="utf-8")
    method = MethodInfo(
        name="update",
        class_name="BoardService",
        class_fqcn="App\\Services\\BoardService",
        file_path=relative,
        file_hash="safe",
        parameters=["array $rowLayout"],
        line_start=2,
        line_end=17,
        call_sites=["DB::raw(implode(' ', $cases))"],
    )
    facts = Facts(project_path=str(tmp_path), methods=[method])
    rule = SqlInjectionRiskRule(RuleConfig())
    assert rule.analyze(facts) == []

    unsafe_source = safe_source.replace("($rowIndex + $colIndex + 1)", "$request->input('column')")
    path.write_text(unsafe_source, encoding="utf-8")
    assert len(rule.analyze(facts)) == 1


def test_complexity_excludes_linear_dto_normalization_but_keeps_workflows(tmp_path: Path) -> None:
    relative = "app/ReadModels/StateBuilder.php"
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    source = """<?php
function build($session) {
    if ($session === null) {
        return new SessionData(id: null, name: null, mode: null, round: null, score: null);
    }
    return new SessionData(
        id: $session->id !== null ? (int) $session->id : null,
        name: $session->name ?? null,
        mode: $session->mode ?? 'solo',
        round: $session->round !== null ? (int) $session->round : null,
        score: $session->score !== null ? (int) $session->score : null,
    );
}
"""
    path.write_text(source, encoding="utf-8")
    method = MethodInfo(
        name="build",
        class_name="StateBuilder",
        class_fqcn="App\\ReadModels\\StateBuilder",
        file_path=relative,
        file_hash="dto",
        line_start=2,
        line_end=13,
        loc=12,
    )
    metrics = {
        method.method_fqn: MethodMetrics(
            method_fqn=method.method_fqn,
            file_path=relative,
            cyclomatic_complexity=20,
            cognitive_complexity=3,
            conditional_count=6,
            loop_count=0,
        )
    }
    facts = Facts(project_path=str(tmp_path), methods=[method])
    assert HighComplexityRule(RuleConfig(thresholds={"max_cyclomatic": 10})).analyze(facts, metrics) == []

    workflow = metrics[method.method_fqn].model_copy(update={"loop_count": 2})
    metrics[method.method_fqn] = workflow
    source = source.replace("return new SessionData(\n", "foreach ($items as $item) { if ($item) { process($item); } }\n    return new SessionData(\n")
    path.write_text(source, encoding="utf-8")
    assert len(HighComplexityRule(RuleConfig(thresholds={"max_cyclomatic": 10})).analyze(facts, metrics)) == 1


def test_long_method_uses_semantic_lines_not_formatting(tmp_path: Path) -> None:
    relative = "app/ReadModels/Projection.php"
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    source = "function build() {\n" + ("\n" * 55) + "return query()->where('active', true)->get();\n}"
    path.write_text(source, encoding="utf-8")
    method = MethodInfo(
        name="build",
        class_name="Projection",
        class_fqcn="App\\ReadModels\\Projection",
        file_path=relative,
        file_hash="projection",
        line_start=1,
        line_end=58,
        loc=58,
    )
    facts = Facts(project_path=str(tmp_path), methods=[method])
    assert LongMethodRule(RuleConfig(thresholds={"max_lines": 50})).analyze(facts) == []

    path.write_text("\n".join(["function run() {"] + [f"if ($x === {i}) {{ work({i}); }}" for i in range(55)] + ["}"]), encoding="utf-8")
    assert len(LongMethodRule(RuleConfig(thresholds={"max_lines": 50})).analyze(facts)) == 1


def test_god_class_recognizes_thin_contract_facade_without_path_naming() -> None:
    facade = _class("AdminApi", "App\\Application", implements=["AdminApiContract"])
    methods = [
        MethodInfo(
            name="__construct",
            class_name=facade.name,
            class_fqcn=facade.fqcn,
            file_path=facade.file_path,
            file_hash="facade",
            parameters=["AdminCoordinator $coordinator"],
            loc=2,
        )
    ]
    for index in range(20):
        methods.append(
            MethodInfo(
                name=f"operation{index}",
                class_name=facade.name,
                class_fqcn=facade.fqcn,
                file_path=facade.file_path,
                file_hash="facade",
                loc=4 if index < 12 else 8,
                call_sites=["$this->coordinator->handle()"] if index < 12 else ["Model::query()"],
            )
        )
    facts = Facts(project_path=".", classes=[facade], methods=methods)
    rule = GodClassRule(RuleConfig(thresholds={"max_loc": 100, "max_methods": 10}))
    assert rule.analyze(facts) == []

    facade.implements = []
    assert len(rule.analyze(facts)) == 1


def _coupling_facts(*, implements_contract: bool) -> Facts:
    owner = _class(
        "LifecycleBoundary",
        "App\\Application",
        implements=["LifecycleContract"] if implements_contract else [],
    )
    models = [_class(f"Record{index}", "App\\Models") for index in range(8)]
    contract = _class("LifecycleContract", "App\\Contracts")
    methods = []
    for index in range(5):
        methods.append(
            MethodInfo(
                name=f"step{index}",
                class_name=owner.name,
                class_fqcn=owner.fqcn,
                file_path=owner.file_path,
                file_hash="owner",
                loc=20,
                call_sites=[f"Record{model_index}::query()" for model_index in range(8)],
            )
        )
    return Facts(project_path=".", classes=[owner, *models, contract], methods=methods)


def test_high_coupling_recognizes_bounded_persistence_coordinator() -> None:
    rule = HighCouplingClassRule(RuleConfig(thresholds={"max_outgoing": 5}))
    assert rule.analyze(_coupling_facts(implements_contract=True)) == []
    assert len(rule.analyze(_coupling_facts(implements_contract=False))) == 1


def test_array_index_key_allows_generated_positions_but_not_dynamic_data() -> None:
    rule = NoArrayIndexKeyRule(RuleConfig())
    facts = Facts(project_path=".")
    generated = """const Hearts = ({ count }) => (
      <>{Array.from({ length: Math.min(count, 3) }).map((_, i) => <svg key={i}><path /></svg>)}</>
    );"""
    assert rule.analyze_regex("src/Hearts.tsx", generated, facts) == []
    dynamic = "const Rows = ({ rows }) => <>{rows.map((row, i) => <Row key={i} row={row} />)}</>;"
    assert len(rule.analyze_regex("src/Rows.tsx", dynamic, facts)) == 1


def test_empty_state_only_considers_maps_in_render_expressions() -> None:
    rule = MissingEmptyStateRule(RuleConfig())
    facts = Facts(project_path=".")
    guarded = """export default function Leaderboard({ leaderboard }) {
      const update = () => setLeaderboard(prev => prev.map(row => ({ ...row, active: true })));
      return <table><tbody>{leaderboard.length > 0 ? leaderboard.map(row => <tr key={row.id}><td>{row.name}</td></tr>) : <tr><td>No standings</td></tr>}</tbody></table>;
    }"""
    assert rule.analyze_ast("resources/js/Pages/Admin/Leaderboard.tsx", guarded, facts) == []

    unguarded = "export default function Items({ items }) { return <div>{items.map(item => <p key={item.id}>{item.name}</p>)}</div>; }"
    assert len(rule.analyze_ast("resources/js/Pages/Items/Index.tsx", unguarded, facts)) == 1

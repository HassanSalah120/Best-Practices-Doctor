from core.ruleset import RuleConfig
from rules.laravel._dependency_versioning import load_dependency_advisory_catalog
from rules.laravel.authorization_bypass_risk import AuthorizationBypassRiskRule
from rules.laravel.authorization_missing_on_sensitive_reads import (
    AuthorizationMissingOnSensitiveReadsRule,
)
from rules.laravel.composer_dependency_below_secure_version import (
    ComposerDependencyBelowSecureVersionRule,
)
from rules.laravel.inertia_shared_props_eager_query import InertiaSharedPropsEagerQueryRule
from rules.laravel.inertia_shared_props_sensitive_data import InertiaSharedPropsSensitiveDataRule
from rules.laravel.insecure_session_cookie_config import InsecureSessionCookieConfigRule
from rules.laravel.job_http_call_missing_timeout import JobHttpCallMissingTimeoutRule
from rules.laravel.job_missing_idempotency_guard import JobMissingIdempotencyGuardRule
from rules.laravel.job_missing_retry_policy import JobMissingRetryPolicyRule
from rules.laravel.npm_dependency_below_secure_version import NpmDependencyBelowSecureVersionRule
from rules.laravel.policy_coverage_on_mutations import PolicyCoverageOnMutationsRule
from rules.laravel.unsafe_csp_policy import UnsafeCspPolicyRule
from schemas.facts import ClassInfo, Facts, MethodInfo, QueryUsage, RouteInfo


def test_authorization_missing_on_sensitive_reads_flags_sensitive_show_without_policy():
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="PatientsController",
            fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            file_hash="deadbeef",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="show",
            class_name="PatientsController",
            class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            file_hash="deadbeef",
            line_start=12,
            line_end=28,
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            line_number=14,
            method_name="show",
            model="Patient",
            method_chain="findOrFail",
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/clinic/patients/{patient}",
            controller="Clinic\\PatientsController",
            action="show",
            middleware=["web", "auth", "verified"],
            file_path="routes/web.php",
            line_number=22,
        ),
    )

    findings = (
        AuthorizationMissingOnSensitiveReadsRule(RuleConfig())
        .run(
            facts,
            project_type="laravel_blade",
        )
        .findings
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "authorization-missing-on-sensitive-reads"


def test_authorization_missing_on_sensitive_reads_skips_when_authorize_present():
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="PatientsController",
            fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            file_hash="deadbeef",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="show",
            class_name="PatientsController",
            class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            file_hash="deadbeef",
            line_start=12,
            line_end=28,
            call_sites=["$this->authorize('view', $patient);"],
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            line_number=14,
            method_name="show",
            model="Patient",
            method_chain="findOrFail",
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/clinic/patients/{patient}",
            controller="Clinic\\PatientsController",
            action="show",
            middleware=["web", "auth", "verified"],
            file_path="routes/web.php",
            line_number=22,
        ),
    )

    findings = (
        AuthorizationMissingOnSensitiveReadsRule(RuleConfig())
        .run(
            facts,
            project_type="laravel_blade",
        )
        .findings
    )
    assert findings == []


def test_authorization_missing_on_sensitive_reads_skips_when_controller_uses_authorize_resource():
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="PatientsController",
            fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            file_hash="deadbeef",
        ),
    )
    facts.methods.extend(
        [
            MethodInfo(
                name="__construct",
                class_name="PatientsController",
                class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
                file_path="app/Http/Controllers/Clinic/PatientsController.php",
                file_hash="deadbeef",
                call_sites=["$this->authorizeResource(Patient::class, 'patient');"],
            ),
            MethodInfo(
                name="show",
                class_name="PatientsController",
                class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
                file_path="app/Http/Controllers/Clinic/PatientsController.php",
                file_hash="deadbeef",
                line_start=12,
                line_end=28,
            ),
        ],
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            line_number=14,
            method_name="show",
            model="Patient",
            method_chain="findOrFail",
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/clinic/patients/{patient}",
            controller="Clinic\\PatientsController",
            action="show",
            middleware=["web", "auth", "verified"],
            file_path="routes/web.php",
            line_number=22,
        ),
    )

    findings = (
        AuthorizationMissingOnSensitiveReadsRule(RuleConfig())
        .run(
            facts,
            project_type="laravel_blade",
        )
        .findings
    )
    assert findings == []


def test_sensitive_read_route_guard_is_scoped_to_controller_fqcn():
    facts = Facts(project_path=".")
    guarded_file = "modules/Admin/PatientsController.php"
    unguarded_file = "modules/Clinic/PatientsController.php"
    guarded = ClassInfo(
        name="PatientsController",
        fqcn="Modules\\Admin\\PatientsController",
        file_path=guarded_file,
        file_hash="admin",
    )
    unguarded = ClassInfo(
        name="PatientsController",
        fqcn="Modules\\Clinic\\PatientsController",
        file_path=unguarded_file,
        file_hash="clinic",
    )
    facts.classes.extend([guarded, unguarded])
    facts.controllers.extend([guarded, unguarded])
    facts.methods.append(
        MethodInfo(
            name="show",
            class_name="PatientsController",
            class_fqcn="Modules\\Clinic\\PatientsController",
            file_path=unguarded_file,
            file_hash="clinic",
            line_start=12,
            line_end=28,
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path=unguarded_file,
            line_number=14,
            method_name="show",
            model="Patient",
            method_chain="findOrFail",
        ),
    )
    facts.routes.extend(
        [
            RouteInfo(
                method="GET",
                uri="/admin/patients/{patient}",
                controller="Modules\\Admin\\PatientsController",
                action="show",
                middleware=["web", "auth", "can:view,patient"],
                file_path="modules/Admin/routes.php",
            ),
            RouteInfo(
                method="GET",
                uri="/clinic/patients/{patient}",
                controller="Modules\\Clinic\\PatientsController",
                action="show",
                middleware=["web", "auth"],
                file_path="modules/Clinic/routes.php",
            ),
        ],
    )

    findings = AuthorizationMissingOnSensitiveReadsRule(RuleConfig()).analyze(facts)
    assert len(findings) == 1
    assert findings[0].file == unguarded_file


def test_authorization_missing_on_sensitive_reads_skips_mutating_admin_route():
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="ManagementController",
            fqcn="App\\Http\\Controllers\\Admin\\ManagementController",
            file_path="app/Http/Controllers/Admin/ManagementController.php",
            file_hash="deadbeef",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="bulkMoveWords",
            class_name="ManagementController",
            class_fqcn="App\\Http\\Controllers\\Admin\\ManagementController",
            file_path="app/Http/Controllers/Admin/ManagementController.php",
            file_hash="deadbeef",
            line_start=140,
            line_end=150,
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Admin/ManagementController.php",
            line_number=143,
            method_name="bulkMoveWords",
            model="Category",
            method_chain="findOrFail",
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="POST",
            uri="/admin/words/bulk-move",
            controller="Admin\\ManagementController",
            action="bulkMoveWords",
            middleware=["web", "auth", "verified", "admin"],
            file_path="routes/web.php",
        ),
    )

    assert AuthorizationMissingOnSensitiveReadsRule(RuleConfig()).analyze(facts) == []


def test_insecure_session_cookie_config_flags_weak_settings():
    rule = InsecureSessionCookieConfigRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
return [
    'http_only' => false,
    'secure' => env('SESSION_SECURE_COOKIE', false),
    'same_site' => null,
];
"""

    findings = rule.analyze_regex("config/session.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "insecure-session-cookie-config"


def test_insecure_session_cookie_config_skips_hardened_settings():
    rule = InsecureSessionCookieConfigRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
return [
    'http_only' => true,
    'secure' => env('SESSION_SECURE_COOKIE', true),
    'same_site' => 'lax',
];
"""

    findings = rule.analyze_regex("config/session.php", content, facts)
    assert findings == []


def test_unsafe_csp_policy_flags_unsafe_inline():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
$response->headers->set('Content-Security-Policy', \"default-src 'self'; script-src 'self' 'unsafe-inline'\");
"""

    findings = rule.analyze_regex("app/Http/Middleware/SecurityHeaders.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "unsafe-csp-policy"
    assert findings[0].severity.value == "high"
    assert "script-src" in findings[0].context


def test_unsafe_csp_policy_skips_safe_policy():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
$response->headers->set('Content-Security-Policy', \"default-src 'self'; script-src 'self' 'nonce-123'\");
"""

    findings = rule.analyze_regex("app/Http/Middleware/SecurityHeaders.php", content, facts)
    assert findings == []


def test_unsafe_csp_policy_calibrates_inline_styles_without_claiming_script_execution():
    rule = UnsafeCspPolicyRule(RuleConfig(thresholds={"report_style_inline": True}))
    facts = Facts(project_path=".")
    content = """
<?php
$response->headers->set('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'");
"""

    findings = rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts)

    assert len(findings) == 1
    assert findings[0].severity.value == "medium"
    assert "does not by itself enable inline JavaScript" in findings[0].why_it_matters
    assert "style-src" in findings[0].context


def test_unsafe_csp_policy_omits_style_only_allowance_in_normal_scan():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """<?php
$response->headers->set('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'");
"""

    assert rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts) == []


def test_unsafe_csp_policy_skips_style_src_attr_when_parent_is_strict():
    rule = UnsafeCspPolicyRule(RuleConfig(thresholds={"report_style_inline": True}))
    facts = Facts(project_path=".")
    content = """<?php
$response->headers->set('Content-Security-Policy', "default-src 'self'; style-src 'self' https://fonts.googleapis.com; style-src-attr 'unsafe-inline'");
"""

    findings = rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts)
    assert findings == []


def test_unsafe_csp_policy_flags_when_parent_style_src_also_permits_unsafe_inline():
    rule = UnsafeCspPolicyRule(RuleConfig(thresholds={"report_style_inline": True}))
    facts = Facts(project_path=".")
    content = """<?php
$response->headers->set('Content-Security-Policy', "default-src 'self'; style-src 'self' 'unsafe-inline'; style-src-attr 'unsafe-inline'");
"""

    findings = rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts)
    assert len(findings) == 2
    assert any("style-src" in f.context for f in findings)


def test_unsafe_csp_policy_understands_javascript_development_guard():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
if (import.meta.env.DEV) {
  policy += "script-src 'self' 'unsafe-eval'";
}
"""

    assert rule.analyze_regex("build/security-policy.ts", content, facts) == []


def test_unsafe_csp_policy_skips_nonce_compatibility_fallback():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
$policy = "script-src 'nonce-{$nonce}' 'strict-dynamic' 'unsafe-inline'";
$response->headers->set('Content-Security-Policy', $policy);
"""

    assert rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts) == []


def test_unsafe_csp_policy_skips_development_only_vite_allowance():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
if (app()->environment('local')) {
    $policy .= "script-src 'self' 'unsafe-eval'; connect-src ws://localhost:5173";
}
"""

    assert rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts) == []


def test_unsafe_csp_policy_still_flags_unconditional_policy_beside_local_policy():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
$policy = "script-src 'self' 'unsafe-inline';";
if (app()->isLocal()) {
    $policy .= "script-src 'self' 'unsafe-eval';";
}
"""

    findings = rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts)

    assert len(findings) == 1
    assert "unsafe-inline" in findings[0].description


def test_unsafe_csp_policy_skips_report_only_rollout_and_comments():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
// Enforcing example: script-src 'unsafe-inline'
header("Content-Security-Policy-Report-Only: script-src 'self' 'unsafe-inline'");
"""

    assert rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts) == []


def test_unsafe_csp_policy_does_not_confuse_report_only_and_enforcing_headers():
    rule = UnsafeCspPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
header("Content-Security-Policy-Report-Only: script-src 'self' 'unsafe-inline'");
header("Content-Security-Policy: script-src 'self' 'nonce-{$nonce}'");
"""

    assert rule.analyze_regex("src/Http/BrowserPolicy.php", content, facts) == []


def test_job_missing_idempotency_guard_flags_side_effecting_job():
    rule = JobMissingIdempotencyGuardRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class SendCampaignJob implements ShouldQueue
{
    public function handle(): void
    {
        Mail::to($this->email)->send($message);
    }
}
"""

    findings = rule.analyze_regex("app/Jobs/SendCampaignJob.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "job-missing-idempotency-guard"


def test_job_missing_idempotency_guard_skips_unique_job():
    rule = JobMissingIdempotencyGuardRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class SendCampaignJob implements ShouldQueue, ShouldBeUnique
{
    public function uniqueId(): string
    {
        return (string) $this->campaignId;
    }

    public function handle(): void
    {
        Mail::to($this->email)->send($message);
    }
}
"""

    findings = rule.analyze_regex("app/Jobs/SendCampaignJob.php", content, facts)
    assert findings == []


def test_composer_dependency_below_secure_version_flags_lockfile_version():
    rule = ComposerDependencyBelowSecureVersionRule(RuleConfig())
    facts = Facts(project_path=".", files=["composer.lock"])
    content = """
{
  "packages": [
    { "name": "league/commonmark", "version": "2.8.0" }
  ]
}
"""

    findings = rule.analyze_regex("composer.lock", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "composer-dependency-below-secure-version"


def test_composer_dependency_below_secure_version_skips_patched_version():
    rule = ComposerDependencyBelowSecureVersionRule(RuleConfig())
    facts = Facts(project_path=".", files=["composer.lock"])
    content = """
{
  "packages": [
    { "name": "league/commonmark", "version": "2.8.1" }
  ]
}
"""

    findings = rule.analyze_regex("composer.lock", content, facts)
    assert findings == []


def test_npm_dependency_below_secure_version_flags_package_json_without_lock():
    rule = NpmDependencyBelowSecureVersionRule(RuleConfig())
    facts = Facts(project_path=".", files=["package.json"])
    content = """
{
  "dependencies": {
    "dompurify": "^3.3.1"
  }
}
"""

    findings = rule.analyze_regex("package.json", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "npm-dependency-below-secure-version"


def test_npm_dependency_below_secure_version_skips_patched_lockfile_version():
    rule = NpmDependencyBelowSecureVersionRule(RuleConfig())
    facts = Facts(project_path=".", files=["package-lock.json"])
    content = """
{
  "packages": {
    "": { "name": "demo" },
    "node_modules/dompurify": { "version": "3.3.2" }
  }
}
"""

    findings = rule.analyze_regex("package-lock.json", content, facts)
    assert findings == []


def test_inertia_shared_props_sensitive_data_flags_raw_user_share():
    rule = InertiaSharedPropsSensitiveDataRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class HandleInertiaRequests {
    public function share(Request $request): array {
        return array_merge(parent::share($request), [
            'auth.user' => $request->user(),
        ]);
    }
}
"""

    findings = rule.analyze_regex("app/Http/Middleware/HandleInertiaRequests.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "inertia-shared-props-sensitive-data"


def test_inertia_shared_props_sensitive_data_skips_whitelisted_fields():
    rule = InertiaSharedPropsSensitiveDataRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class HandleInertiaRequests {
    public function share(Request $request): array {
        return array_merge(parent::share($request), [
            'auth.user' => fn () => $request->user()?->only('id', 'name', 'email'),
        ]);
    }
}
"""

    findings = rule.analyze_regex("app/Http/Middleware/HandleInertiaRequests.php", content, facts)
    assert findings == []


def test_inertia_shared_props_eager_query_flags_direct_count():
    rule = InertiaSharedPropsEagerQueryRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class HandleInertiaRequests {
    public function share(Request $request): array {
        return array_merge(parent::share($request), [
            'stats' => Order::count(),
        ]);
    }
}
"""

    findings = rule.analyze_regex("app/Http/Middleware/HandleInertiaRequests.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "inertia-shared-props-eager-query"


def test_inertia_shared_props_eager_query_skips_lazy_closure():
    rule = InertiaSharedPropsEagerQueryRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class HandleInertiaRequests {
    public function share(Request $request): array {
        return array_merge(parent::share($request), [
            'stats' => fn () => Order::count(),
        ]);
    }
}
"""

    findings = rule.analyze_regex("app/Http/Middleware/HandleInertiaRequests.php", content, facts)
    assert findings == []


def test_job_missing_retry_policy_flags_side_effect_job_without_retry_controls():
    rule = JobMissingRetryPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class SyncBillingJob implements ShouldQueue
{
    public function handle(): void
    {
        Http::post('https://api.example.com/sync', []);
    }
}
"""

    findings = rule.analyze_regex("app/Jobs/SyncBillingJob.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "job-missing-retry-policy"


def test_job_missing_retry_policy_skips_job_with_backoff():
    rule = JobMissingRetryPolicyRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class SyncBillingJob implements ShouldQueue
{
    public $tries = 3;

    public function backoff(): array
    {
        return [10, 30, 60];
    }

    public function handle(): void
    {
        Http::post('https://api.example.com/sync', []);
    }
}
"""

    findings = rule.analyze_regex("app/Jobs/SyncBillingJob.php", content, facts)
    assert findings == []


def test_job_http_call_missing_timeout_flags_http_job_without_timeout():
    rule = JobHttpCallMissingTimeoutRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class SyncBillingJob implements ShouldQueue
{
    public function handle(): void
    {
        Http::post('https://api.example.com/sync', []);
    }
}
"""

    findings = rule.analyze_regex("app/Jobs/SyncBillingJob.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "job-http-call-missing-timeout"


def test_job_http_call_missing_timeout_skips_job_with_timeout():
    rule = JobHttpCallMissingTimeoutRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
<?php
class SyncBillingJob implements ShouldQueue
{
    public $timeout = 60;

    public function handle(): void
    {
        Http::timeout(10)->post('https://api.example.com/sync', []);
    }
}
"""

    findings = rule.analyze_regex("app/Jobs/SyncBillingJob.php", content, facts)
    assert findings == []


def test_policy_coverage_on_mutations_skips_authorize_resource_controller():
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="PatientsController",
            fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            file_hash="deadbeef",
        ),
    )
    facts.methods.extend(
        [
            MethodInfo(
                name="__construct",
                class_name="PatientsController",
                class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
                file_path="app/Http/Controllers/Clinic/PatientsController.php",
                file_hash="deadbeef",
                call_sites=["$this->authorizeResource(Patient::class, 'patient');"],
            ),
            MethodInfo(
                name="update",
                class_name="PatientsController",
                class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
                file_path="app/Http/Controllers/Clinic/PatientsController.php",
                file_hash="deadbeef",
                line_start=20,
                line_end=40,
            ),
        ],
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            line_number=25,
            method_name="update",
            model="Patient",
            method_chain="findOrFail->update",
        ),
    )

    findings = (
        PolicyCoverageOnMutationsRule(RuleConfig())
        .run(
            facts,
            project_type="laravel_blade",
        )
        .findings
    )
    assert findings == []


def test_authorization_bypass_risk_skips_authorize_resource_controller():
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="PatientsController",
            fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            file_hash="deadbeef",
        ),
    )
    facts.methods.extend(
        [
            MethodInfo(
                name="__construct",
                class_name="PatientsController",
                class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
                file_path="app/Http/Controllers/Clinic/PatientsController.php",
                file_hash="deadbeef",
                call_sites=["$this->authorizeResource(Patient::class, 'patient');"],
            ),
            MethodInfo(
                name="update",
                class_name="PatientsController",
                class_fqcn="App\\Http\\Controllers\\Clinic\\PatientsController",
                file_path="app/Http/Controllers/Clinic/PatientsController.php",
                file_hash="deadbeef",
                line_start=20,
                line_end=40,
            ),
        ],
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/PatientsController.php",
            line_number=25,
            method_name="update",
            model="Patient",
            method_chain="findOrFail->update",
        ),
    )

    findings = (
        AuthorizationBypassRiskRule(RuleConfig())
        .run(
            facts,
            project_type="laravel_blade",
        )
        .findings
    )
    assert findings == []


def test_dependency_advisory_catalog_loads_curated_entries():
    catalog = load_dependency_advisory_catalog()
    assert catalog["composer"]["league/commonmark"].minimum_version == "2.8.1"
    assert catalog["npm"]["dompurify"].minimum_version == "3.3.2"

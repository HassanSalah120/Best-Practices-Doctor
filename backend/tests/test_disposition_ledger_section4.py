"""
Disposition Ledger Section 4 Regression Tests

Verifies false positive suppression and true positive detection across:
1. policy-coverage-on-mutations (user-scoped ownership deletions, re-authentication / current_password validation)
2. unsafe-redirect / unsafe-external-redirect (ternary route redirects, SMART OAuth error redirect allowlists)
3. console-command-missing-tenant-scope (facade File::get reading local fixtures vs. unscoped tenant model queries)
4. csrf-exception-wildcard-risk (narrow parameterized webhook endpoints vs. broad wildcards)
"""

from __future__ import annotations

import pytest

from core.ruleset import RuleConfig
from rules.laravel.console_command_missing_tenant_scope import (
    ConsoleCommandMissingTenantScopeRule,
)
from rules.laravel.csrf_exception_wildcard_risk import CsrfExceptionWildcardRiskRule
from rules.laravel.policy_coverage_on_mutations import PolicyCoverageOnMutationsRule
from rules.laravel.unsafe_external_redirect import UnsafeExternalRedirectRule
from rules.laravel.unsafe_redirect import UnsafeRedirectRule
from schemas.facts import ClassInfo, Facts, MethodInfo, QueryUsage, RouteInfo, ValidationUsage


# -----------------------------------------------------------------------------
# 1. policy-coverage-on-mutations
# -----------------------------------------------------------------------------

def test_policy_coverage_skips_user_scoped_session_deletion():
    """SessionController::destroy constrained by where('user_id', $user->id) with current_password is safe."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="SessionController",
            fqcn="App\\Http\\Controllers\\Clinic\\SessionController",
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            file_hash="hash_session_ctrl",
        )
    )
    facts.methods.append(
        MethodInfo(
            name="destroy",
            class_name="SessionController",
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            file_hash="hash_session_ctrl",
            line_start=50,
            line_end=69,
            call_sites=[
                "$request->validate(['password' => 'required|current_password'])",
                "$user = $request->user()",
                "session()->getId()",
                "DB::table('sessions')->where('id', $sessionId)->where('user_id', $user->id)->delete()",
                "Redirect::back()->with('success', 'Session terminated successfully.')",
            ],
        )
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            line_number=63,
            method_name="destroy",
            model="sessions",
            method_chain="where->where->delete",
            query_type="delete",
        )
    )
    facts.routes.append(
        RouteInfo(
            method="DELETE",
            uri="/profile/sessions/{sessionId}",
            controller="SessionController",
            action="destroy",
            file_path="app/Http/RouteRegistrars/Admin/ProfileRegistrar.php",
            line_number=33,
        )
    )

    rule = PolicyCoverageOnMutationsRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_policy_coverage_skips_session_destroy_others_with_validation_fact():
    """SessionController::destroyOthers with current_password validation rule in facts is safe."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="SessionController",
            fqcn="App\\Http\\Controllers\\Clinic\\SessionController",
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            file_hash="hash_session_ctrl",
        )
    )
    facts.methods.append(
        MethodInfo(
            name="destroyOthers",
            class_name="SessionController",
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            file_hash="hash_session_ctrl",
            line_start=74,
            line_end=89,
            call_sites=[
                "$user = $request->user()",
                "session()->getId()",
                "DB::table('sessions')->where('user_id', $user->id)->where('id', '!=', $currentSessionId)->delete()",
                "Redirect::back()->with('success', 'All other sessions terminated successfully.')",
            ],
        )
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            line_number=83,
            method_name="destroyOthers",
            model="sessions",
            method_chain="where->where->delete",
            query_type="delete",
        )
    )
    facts.validations.append(
        ValidationUsage(
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            line_number=76,
            method_name="destroyOthers",
            rules={"password": ["required", "current_password"]},
        )
    )
    facts.routes.append(
        RouteInfo(
            method="POST",
            uri="/profile/sessions/destroy-others",
            controller="SessionController",
            action="destroyOthers",
            file_path="app/Http/RouteRegistrars/Admin/ProfileRegistrar.php",
            line_number=34,
        )
    )

    rule = PolicyCoverageOnMutationsRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_policy_coverage_flags_unscoped_mutation_without_authorization():
    """Unscoped mutating action without policy, gate, ownership, or auth middleware must be flagged."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="PatientController",
            fqcn="App\\Http\\Controllers\\PatientController",
            file_path="app/Http/Controllers/PatientController.php",
            file_hash="hash_patient_ctrl",
        )
    )
    facts.methods.append(
        MethodInfo(
            name="destroy",
            class_name="PatientController",
            file_path="app/Http/Controllers/PatientController.php",
            file_hash="hash_patient_ctrl",
            line_start=40,
            line_end=48,
            call_sites=[
                "Patient::where('id', $id)->delete()",
            ],
        )
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/PatientController.php",
            line_number=42,
            method_name="destroy",
            model="Patient",
            method_chain="where->delete",
            query_type="delete",
        )
    )
    facts.routes.append(
        RouteInfo(
            method="DELETE",
            uri="/patients/{id}",
            controller="PatientController",
            action="destroy",
            file_path="routes/web.php",
            line_number=20,
        )
    )

    rule = PolicyCoverageOnMutationsRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert len(findings) == 1
    assert findings[0].rule_id == "policy-coverage-on-mutations"


# -----------------------------------------------------------------------------
# 2. unsafe-redirect / unsafe-external-redirect
# -----------------------------------------------------------------------------

def test_unsafe_redirect_skips_ternary_route_redirect():
    """DemoController::exit redirecting via ternary of route() builders is safe."""
    rule = UnsafeRedirectRule(RuleConfig())
    facts = Facts(project_path=".")

    content = """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Http\\RedirectResponse;
use Illuminate\\Http\\Request;

class DemoController extends Controller
{
    public function exit(Request $request): RedirectResponse
    {
        return redirect()->to(
            $this->demoService->isPublicEntryEnabled()
                ? route('demo.landing')
                : route('login')
        );
    }
}
"""
    findings = rule.analyze_regex("app/Http/Controllers/DemoController.php", content, facts)
    assert findings == []


def test_unsafe_redirect_skips_smart_oauth_error_redirect():
    """FhirAuthorizationController::show delegating to FhirSmartAuthorizationService::errorRedirect is safe."""
    rule = UnsafeRedirectRule(RuleConfig())
    facts = Facts(project_path=".")

    content = """<?php
namespace App\\Http\\Controllers\\Api\\Fhir\\R4;

use App\\Services\\Fhir\\FhirSmartAuthorizationService;
use App\\Services\\Fhir\\FhirSmartAuthorizationException;
use Illuminate\\Http\\Request;
use Illuminate\\Http\\RedirectResponse;

class FhirAuthorizationController extends Controller
{
    public function __construct(private readonly FhirSmartAuthorizationService $authorization) {}

    public function show(Request $request): RedirectResponse
    {
        try {
            $auth = $this->authorization->prepare($request);
        } catch (FhirSmartAuthorizationException $exception) {
            $redirect = $this->authorization->errorRedirect($exception);

            return $redirect !== null
                ? redirect()->away($redirect)
                : response()->json(['error' => $exception->error], 400);
        }
        return redirect()->away($redirect);
    }
}
"""
    findings = rule.analyze_regex(
        "app/Http/Controllers/Api/Fhir/R4/FhirAuthorizationController.php",
        content,
        facts,
    )
    assert findings == []


def test_unsafe_redirect_flags_untrusted_input_redirect():
    """Unvalidated redirect away using request input must be flagged."""
    rule = UnsafeExternalRedirectRule(RuleConfig())
    facts = Facts(project_path=".")

    content = """<?php
namespace App\\Http\\Controllers;

use Illuminate\\Http\\Request;

class RedirectController extends Controller
{
    public function jump(Request $request)
    {
        $target = $request->query('url');
        return redirect()->away($target);
    }
}
"""
    findings = rule.analyze_regex("app/Http/Controllers/RedirectController.php", content, facts)
    assert len(findings) == 1
    assert "target" in findings[0].description.lower() or "variable" in findings[0].description.lower()


# -----------------------------------------------------------------------------
# 3. console-command-missing-tenant-scope
# -----------------------------------------------------------------------------

def test_console_command_skips_file_facade_fixture_validation():
    """ValidateFhirR4FixturesCommand reading local JSON test fixtures via File::get is safe."""
    rule = ConsoleCommandMissingTenantScopeRule(RuleConfig())
    facts = Facts(project_path=".")
    facts.project_context.tenant_mode = "tenant"

    content = """<?php
namespace App\\Console\\Commands;

use Illuminate\\Console\\Command;
use Illuminate\\Support\\Facades\\File;

class ValidateFhirR4FixturesCommand extends Command
{
    protected $signature = 'fhir:validate-r4-fixtures';

    public function handle(): int
    {
        $files = File::glob(base_path('tests/Fixtures/Fhir/R4/*.json'));
        foreach ($files as $file) {
            $resource = json_decode(File::get($file), true, 64, JSON_THROW_ON_ERROR);
        }
        return self::SUCCESS;
    }
}
"""
    findings = rule.analyze_regex(
        "app/Console/Commands/ValidateFhirR4FixturesCommand.php",
        content,
        facts,
    )
    assert findings == []


def test_console_command_flags_unscoped_tenant_model_query():
    """Console command running unscoped queries on tenant models must be flagged."""
    rule = ConsoleCommandMissingTenantScopeRule(RuleConfig())
    facts = Facts(project_path=".")
    facts.project_context.tenant_mode = "tenant"

    content = """<?php
namespace App\\Console\\Commands;

use App\\Models\\Invoice;
use Illuminate\\Console\\Command;

class ProcessInvoicesCommand extends Command
{
    protected $signature = 'invoices:process';

    public function handle(): int
    {
        $invoices = Invoice::whereIn('status', ['overdue'])->get();
        return self::SUCCESS;
    }
}
"""
    findings = rule.analyze_regex(
        "app/Console/Commands/ProcessInvoicesCommand.php",
        content,
        facts,
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "console-command-missing-tenant-scope"


# -----------------------------------------------------------------------------
# 4. csrf-exception-wildcard-risk
# -----------------------------------------------------------------------------

def test_csrf_wildcard_skips_narrow_parameterized_webhook_endpoints():
    """CSRF exemption '/webhooks/twilio/status/*' matching route parameter {clinic} is safe."""
    rule = CsrfExceptionWildcardRiskRule(RuleConfig())
    facts = Facts(project_path=".")

    content = """<?php
use Illuminate\\Foundation\\Application;
use Illuminate\\Foundation\\Configuration\\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->validateCsrfTokens(except: [
            '/webhooks/twilio',
            '/webhooks/twilio/status/*',
            '/webhooks/meta-whatsapp',
        ]);
    })->create();
"""
    findings = rule.analyze_regex("bootstrap/app.php", content, facts)
    assert findings == []


def test_csrf_wildcard_flags_broad_webhooks_wildcard():
    """Broad exemption 'webhooks/*' matching all possible webhook routes must be flagged."""
    rule = CsrfExceptionWildcardRiskRule(RuleConfig())
    facts = Facts(project_path=".")

    content = """<?php
$middleware->validateCsrfTokens(except: [
    'webhooks/*',
]);
"""
    findings = rule.analyze_regex("bootstrap/app.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "csrf-exception-wildcard-risk"


def test_csrf_wildcard_flags_root_wildcard():
    """Global '*' CSRF exception must be flagged."""
    rule = CsrfExceptionWildcardRiskRule(RuleConfig())
    facts = Facts(project_path=".")

    content = """<?php
$middleware->validateCsrfTokens(except: [
    '*',
]);
"""
    findings = rule.analyze_regex("bootstrap/app.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "csrf-exception-wildcard-risk"

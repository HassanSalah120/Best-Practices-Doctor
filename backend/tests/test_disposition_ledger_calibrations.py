from core.ruleset import RuleConfig
from rules.laravel.forced_login_without_authorization import ForcedLoginWithoutAuthorizationRule
from rules.laravel.hardcoded_secrets import HardcodedSecretsRule
from rules.laravel.missing_auth_on_mutating_api_routes import MissingAuthOnMutatingApiRoutesRule
from schemas.facts import Facts, RouteInfo


def test_forced_login_suppresses_invitation_acceptance_onboarding_flow() -> None:
    rule = ForcedLoginWithoutAuthorizationRule()
    facts = Facts(project_path=".")

    invitation_controller = """<?php
namespace App\\Http\\Controllers\\Auth;

use App\\Http\\Requests\\AcceptInvitationRequest;
use App\\Services\\TeamInvitationService;
use Illuminate\\Http\\RedirectResponse;
use Illuminate\\Support\\Facades\\Auth;

class InvitationAcceptanceController
{
    public function __construct(protected TeamInvitationService $invitations) {}

    public function store(AcceptInvitationRequest $request, string $token): RedirectResponse
    {
        $validated = $request->validated();
        $user = $this->invitations->acceptInvitation(
            $token,
            (string) $validated['password'],
            (string) $validated['name'],
        );

        Auth::login($user);
        $request->session()->regenerate();

        return redirect()->route('dashboard');
    }
}
"""
    findings = rule.analyze_regex(
        "app/Http/Controllers/Auth/InvitationAcceptanceController.php",
        invitation_controller,
        facts,
    )
    assert findings == [], "Legitimate invitation acceptance onboarding flow must not be flagged as forced login"


def test_forced_login_recognizes_abort_403_and_impersonation_guards() -> None:
    rule = ForcedLoginWithoutAuthorizationRule()
    facts = Facts(project_path=".")

    # Impersonation restore session guarded with 403 checks
    impersonation_code = """<?php
namespace App\\Http\\Controllers;

use App\\Models\\User;
use Illuminate\\Support\\Facades\\Auth;

class ImpersonationController
{
    public function leave()
    {
        $currentUser = Auth::user();
        abort_unless($currentUser && $this->service->isImpersonating(), 403);
        $originalUser = $this->service->getOriginalUser();
        abort_unless($originalUser instanceof User, 403);

        Auth::login($originalUser);
        return redirect()->route('dashboard');
    }
}
"""
    findings = rule.analyze_regex(
        "app/Http/Controllers/ImpersonationController.php",
        impersonation_code,
        facts,
    )
    assert findings == [], "abort_unless with 403 and isImpersonating must be recognized as valid authorization"


def test_forced_login_flags_genuine_unauthorized_login_with_target_id() -> None:
    rule = ForcedLoginWithoutAuthorizationRule()
    facts = Facts(project_path=".")

    bypass_code = """<?php
class ImpersonationController
{
    public function enter(Request $request)
    {
        $targetUser = User::findOrFail($request->input('user_id'));
        Auth::login($targetUser);
    }
}
"""
    findings = rule.analyze_regex(
        "app/Http/Controllers/ImpersonationController.php",
        bypass_code,
        facts,
    )
    assert len(findings) == 1
    assert "calls a Laravel login API without an authorization signal" in findings[0].description


def test_hardcoded_secrets_suppresses_password_validation_rules() -> None:
    rule = HardcodedSecretsRule(RuleConfig())
    facts = Facts(project_path=".")

    # From SessionController.php:L77
    validation_code = """<?php
namespace App\\Http\\Controllers\\Clinic;

use Illuminate\\Http\\Request;

class SessionController
{
    public function destroyOthers(Request $request)
    {
        $request->validate([
            'password' => 'required|current_password',
        ]);

        return redirect()->back();
    }

    public function updatePassword(Request $request)
    {
        $request->validate([
            'password' => 'required|string|min:8|confirmed',
        ]);
    }
}
"""
    findings = rule.analyze_regex(
        "app/Http/Controllers/Clinic/SessionController.php",
        validation_code,
        facts,
    )
    assert findings == [], "Password validation rule definitions must never be flagged as hardcoded secrets"


def test_hardcoded_secrets_flags_actual_password_assignment() -> None:
    rule = HardcodedSecretsRule(RuleConfig())
    facts = Facts(project_path=".")

    code = """<?php
class DatabaseSeeder
{
    public function run()
    {
        $password = 'P@ssw0rd123456!';
        User::create(['password' => 'SuperSecret123!']);
    }
}
"""
    findings = rule.analyze_regex(
        "app/Services/DatabaseSeeder.php",
        code,
        facts,
    )
    assert len(findings) >= 1
    assert any(f.rule_id == "hardcoded-secrets" for f in findings)


def test_missing_auth_on_mutating_api_routes_recognizes_fhir_auth_and_terminology_queries() -> None:
    rule = MissingAuthOnMutatingApiRoutesRule(RuleConfig())

    routes = [
        # FHIR mutating routes protected under 'fhir.auth'
        RouteInfo(
            method="POST",
            uri="api/fhir/r4/Patient",
            name="api.fhir.r4.patient.create",
            controller="FhirController",
            action="createPatient",
            middleware=["api", "fhir.context", "fhir.auth", "throttle:api"],
            file_path="routes/fhir-r4.php",
            line_number=84,
            source="static",
        ),
        RouteInfo(
            method="PUT",
            uri="api/fhir/r4/Patient/{id}",
            name="api.fhir.r4.patient.update",
            controller="FhirController",
            action="updatePatient",
            middleware=["fhir.auth", "platform_access"],
            file_path="routes/fhir-r4.php",
            line_number=88,
            source="static",
        ),
        # FHIR Terminology query operation accepting POST for parameters
        RouteInfo(
            method="POST",
            uri="api/fhir/r4/ConceptMap/{id}/$translate",
            name="api.fhir.r4.concept-map.translate",
            controller="FhirTerminologyController",
            action="translate",
            middleware=["api", "fhir"],
            file_path="routes/fhir-r4.php",
            line_number=69,
            source="static",
        ),
        RouteInfo(
            method="POST",
            uri="api/fhir/r4/CodeSystem/{id}/$lookup",
            name="api.fhir.r4.code-system.lookup",
            controller="FhirTerminologyController",
            action="lookup",
            middleware=["api", "fhir"],
            file_path="routes/fhir-r4.php",
            line_number=71,
            source="static",
        ),
    ]

    facts = Facts(project_path=".", routes=routes)
    findings = rule.analyze(facts)
    assert findings == [], "FHIR routes protected by fhir.auth or terminology queries must not be flagged"


def test_missing_auth_flags_genuine_unprotected_mutating_api_route() -> None:
    rule = MissingAuthOnMutatingApiRoutesRule(RuleConfig())

    routes = [
        RouteInfo(
            method="POST",
            uri="api/v1/patients/delete-all",
            name="api.patients.delete-all",
            controller="PatientController",
            action="deleteAll",
            middleware=["api"],
            file_path="routes/api.php",
            line_number=45,
            source="static",
        ),
    ]

    facts = Facts(project_path=".", routes=routes)
    findings = rule.analyze(facts)
    assert len(findings) == 1
    assert "without auth middleware" in findings[0].description

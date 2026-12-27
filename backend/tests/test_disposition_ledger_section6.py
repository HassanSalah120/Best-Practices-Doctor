"""
Tests for calibrated rules (Section 6 reconciliation):
- MissingStrictTypesRule
- MissingFormRequestRule & ControllerInlineValidationRule
- EnumSuggestionRule
- H1SingletonViolationRule
- LongPageNoTocRule
- ApiResponseInconsistentShapeRule
"""

import pytest

from core.ruleset import RuleConfig
from rules.laravel.api_response_inconsistent_shape import ApiResponseInconsistentShapeRule
from rules.laravel.controller_validation_inline import ControllerInlineValidationRule
from rules.laravel.enum_suggestion import EnumSuggestionRule
from rules.laravel.missing_form_request import MissingFormRequestRule
from rules.php.missing_strict_types import MissingStrictTypesRule
from rules.react.long_page_no_toc import LongPageNoTocRule
from rules.react.react_seo_expansion_rules import H1SingletonViolationRule
from schemas.facts import ClassInfo, Facts, StringLiteral, ValidationUsage


# ---------------------------------------------------------------------------
# 1. MissingStrictTypesRule Tests
# ---------------------------------------------------------------------------

def test_missing_strict_types_true_positive():
    rule = MissingStrictTypesRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """<?php

namespace App\\Services;

class InvoiceService
{
    public function generate(): void {}
}
"""
    findings = rule.analyze_regex("app/Services/InvoiceService.php", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "missing-strict-types"


def test_missing_strict_types_skips_config_and_bootstrap_arrays_with_class_operator():
    rule = MissingStrictTypesRule(RuleConfig())
    facts = Facts(project_path=".")

    # bootstrap/providers.php with ::class
    bootstrap_content = """<?php

return [
    App\\Providers\\AppServiceProvider::class,
    App\\Providers\\HorizonServiceProvider::class,
];
"""
    assert rule.analyze_regex("bootstrap/providers.php", bootstrap_content, facts) == []

    # config/telescope.php
    config_content = """<?php

return [
    'domain' => env('TELESCOPE_DOMAIN'),
    'path' => env('TELESCOPE_PATH', 'telescope'),
    'driver' => env('TELESCOPE_DRIVER', 'database'),
    'storage' => [
        'database' => [
            'connection' => env('DB_CONNECTION', 'mysql'),
            'chunk' => 1000,
        ],
    ],
    'watchers' => [
        Laravel\\Telescope\\Watchers\\QueryWatcher::class => [
            'enabled' => env('TELESCOPE_QUERY_WATCHER', true),
        ],
    ],
];
"""
    assert rule.analyze_regex("config/telescope.php", config_content, facts) == []


# ---------------------------------------------------------------------------
# 2. MissingFormRequestRule & ControllerInlineValidationRule Tests
# ---------------------------------------------------------------------------

def test_missing_form_request_true_positive():
    facts = Facts(project_path=".")
    controller = ClassInfo(
        name="PatientController",
        fqcn="App\\Http\\Controllers\\PatientController",
        file_path="app/Http/Controllers/PatientController.php",
        file_hash="deadbeef",
    )
    facts.controllers.append(controller)
    facts.validations.append(
        ValidationUsage(
            file_path=controller.file_path,
            line_number=20,
            method_name="store",
            validation_type="inline",
            rules={
                "name": ["required", "string", "max:255"],
                "email": ["required", "email", "unique:patients"],
                "phone": ["required", "string"],
                "dob": ["required", "date"],
            },
        ),
    )

    rule = MissingFormRequestRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_api").findings
    assert any(f.rule_id == "missing-form-request" for f in findings)


def test_missing_form_request_skips_single_field_and_query_filters():
    facts = Facts(project_path=".")
    controller = ClassInfo(
        name="SearchController",
        fqcn="App\\Http\\Controllers\\SearchController",
        file_path="app/Http/Controllers/SearchController.php",
        file_hash="deadbeef",
    )
    facts.controllers.append(controller)
    # 1-field validation
    facts.validations.append(
        ValidationUsage(
            file_path=controller.file_path,
            line_number=15,
            method_name="search",
            validation_type="inline",
            rules={"q": ["nullable", "string", "max:100"]},
        ),
    )
    # 2-field query parameter validation
    facts.validations.append(
        ValidationUsage(
            file_path=controller.file_path,
            line_number=35,
            method_name="index",
            validation_type="inline",
            rules={"filter": ["nullable", "string"], "page": ["nullable", "integer"]},
        ),
    )

    rule = MissingFormRequestRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_api").findings
    assert not any(f.rule_id == "missing-form-request" for f in findings)


def test_controller_inline_validation_skips_single_field_and_onboarding():
    facts = Facts(project_path=".")
    controller = ClassInfo(
        name="StatusController",
        fqcn="App\\Http\\Controllers\\StatusController",
        file_path="app/Http/Controllers/StatusController.php",
        file_hash="deadbeef",
    )
    facts.controllers.append(controller)
    # 1-field status check
    facts.validations.append(
        ValidationUsage(
            file_path=controller.file_path,
            line_number=25,
            method_name="updateStatus",
            validation_type="inline",
            rules={"status": ["required", "in:active,inactive"]},
        ),
    )
    # Onboarding controller light validation
    onboarding_ctrl = ClassInfo(
        name="OnboardingController",
        fqcn="App\\Http\\Controllers\\Auth\\OnboardingController",
        file_path="app/Http/Controllers/Auth/OnboardingController.php",
        file_hash="deadbeef",
    )
    facts.controllers.append(onboarding_ctrl)
    facts.validations.append(
        ValidationUsage(
            file_path=onboarding_ctrl.file_path,
            line_number=30,
            method_name="setupClinic",
            validation_type="inline",
            rules={
                "clinic_name": ["required", "string"],
                "phone": ["required", "string"],
            },
        ),
    )

    rule = ControllerInlineValidationRule(RuleConfig())
    findings = rule.analyze(facts)
    assert not any(f.rule_id == "controller-inline-validation" for f in findings)


# ---------------------------------------------------------------------------
# 3. EnumSuggestionRule Tests
# ---------------------------------------------------------------------------

def test_enum_suggestion_true_positive_cross_file():
    facts = Facts(project_path=".")
    facts.string_literals = [
        StringLiteral(value="active", occurrences=[("app/Models/User.php", 10, "status"), ("app/Services/ClinicService.php", 20, "status")]),
        StringLiteral(value="inactive", occurrences=[("app/Models/User.php", 30, "status"), ("app/Services/ClinicService.php", 40, "status")]),
        StringLiteral(value="suspended", occurrences=[("app/Models/User.php", 50, "status"), ("app/Services/ClinicService.php", 60, "status")]),
    ]

    rule = EnumSuggestionRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_blade").findings
    assert any(f.rule_id == "enum-suggestion" for f in findings)
    assert any((f.metadata or {}).get("context") == "status" for f in findings)


def test_enum_suggestion_skips_single_file_or_noise_contexts():
    facts = Facts(project_path=".")
    # Single file only: should not suggest a global enum
    facts.string_literals = [
        StringLiteral(value="urgent", occurrences=[("app/Services/AlertService.php", 10, "priority")]),
        StringLiteral(value="normal", occurrences=[("app/Services/AlertService.php", 20, "priority")]),
    ]
    # Noise contexts: reason, access_method, reference_type
    facts.string_literals.extend([
        StringLiteral(value="cancelled_by_patient", occurrences=[("a.php", 10, "reason"), ("b.php", 20, "reason")]),
        StringLiteral(value="doctor_unavailable", occurrences=[("a.php", 30, "reason"), ("b.php", 40, "reason")]),
        StringLiteral(value="biometric", occurrences=[("a.php", 10, "access_method"), ("b.php", 20, "access_method")]),
        StringLiteral(value="password", occurrences=[("a.php", 30, "access_method"), ("b.php", 40, "access_method")]),
    ])

    rule = EnumSuggestionRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_blade").findings
    assert not any(f.rule_id == "enum-suggestion" for f in findings)


def test_enum_suggestion_skips_metadata_and_payload_contexts_section6_items():
    """Verify suppression of the 6 specific false positives reported in Section 6."""
    facts = Facts(project_path=".")
    facts.string_literals = [
        # 1. payer_type (in-memory allocation payload)
        StringLiteral(value="patient", occurrences=[
            ("app/Actions/Insurance/TransitionInsuranceClaimStatusAction.php", 323, "payer_type"),
            ("app/Services/PayerResponsibilityService.php", 74, "payer_type"),
        ]),
        StringLiteral(value="insurance", occurrences=[
            ("app/Actions/Insurance/TransitionInsuranceClaimStatusAction.php", 314, "payer_type"),
            ("app/Services/PayerResponsibilityService.php", 46, "payer_type"),
        ]),

        # 2. record_type (CSV migration template row)
        StringLiteral(value="patient", occurrences=[
            ("app/Http/Controllers/Clinic/ClinicMigrationController.php", 44, "record_type"),
            ("app/Services/ClinicMigrationService.php", 100, "record_type"),
        ]),
        StringLiteral(value="service", occurrences=[
            ("app/Http/Controllers/Clinic/ClinicMigrationController.php", 45, "record_type"),
            ("app/Services/ClinicMigrationService.php", 101, "record_type"),
        ]),

        # 3. application_type (FormRequest prepareForValidation)
        StringLiteral(value="backend", occurrences=[
            ("app/Http/Requests/Clinic/CreateFhirSmartClientRequest.php", 16, "application_type"),
            ("app/Services/FhirClientService.php", 50, "application_type"),
        ]),
        StringLiteral(value="app_launch", occurrences=[
            ("app/Http/Requests/Clinic/CreateFhirSmartClientRequest.php", 30, "application_type"),
            ("app/Services/FhirClientService.php", 55, "application_type"),
        ]),

        # 4. review_status (ClinicalResultReviewService follow-up evaluation)
        StringLiteral(value="follow_up_required", occurrences=[
            ("app/Services/ClinicalResultReviewService.php", 53, "review_status"),
            ("app/Services/ClinicReportService.php", 213, "review_status"),
        ]),
        StringLiteral(value="urgent_action", occurrences=[
            ("app/Services/ClinicalResultReviewService.php", 60, "review_status"),
            ("app/Services/ClinicReportService.php", 220, "review_status"),
        ]),

        # 5. kind (audit log newValues metadata)
        StringLiteral(value="audit_logs", occurrences=[
            ("app/Services/Concerns/HandlesRegisteredUserOperations.php", 245, "kind"),
            ("app/Services/AuditLogService.php", 80, "kind"),
        ]),
        StringLiteral(value="export_data", occurrences=[
            ("app/Services/Concerns/HandlesRegisteredUserOperations.php", 250, "kind"),
            ("app/Services/AuditLogService.php", 85, "kind"),
        ]),

        # 6. document_type (issued document version snapshot record)
        StringLiteral(value="invoice", occurrences=[
            ("app/Services/InvoicePdfService.php", 82, "document_type"),
            ("app/Services/IssuedDocumentVersionService.php", 40, "document_type"),
        ]),
        StringLiteral(value="receipt", occurrences=[
            ("app/Services/InvoicePdfService.php", 90, "document_type"),
            ("app/Services/IssuedDocumentVersionService.php", 45, "document_type"),
        ]),
    ]

    rule = EnumSuggestionRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_blade").findings
    assert findings == []


# ---------------------------------------------------------------------------
# 4. H1SingletonViolationRule Tests
# ---------------------------------------------------------------------------

def test_h1_singleton_true_positive():
    rule = H1SingletonViolationRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
export default function LandingPage() {
    return (
        <main>
            <h1>Welcome to Our Healthcare SaaS</h1>
            <h1>Second Main Title</h1>
        </main>
    );
}
"""
    findings = rule.analyze_regex("resources/js/pages/Landing.tsx", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "h1-singleton-violation"


def test_h1_singleton_skips_noindex_and_conditional_branches():
    rule = H1SingletonViolationRule(RuleConfig())
    facts = Facts(project_path=".")

    # Appointment confirmation with noindex and conditional branches
    content = """
import { SafeInertiaHead } from "@/components/UI/SafeInertiaHead";

export default function AppointmentConfirmationShow({ status }: { status: string }) {
    return (
        <div>
            <SafeInertiaHead title="Appointment Confirmation">
                <meta name="robots" content="noindex,nofollow,noarchive" />
            </SafeInertiaHead>
            <main>
                {status === "ready" && <h1>Confirm your appointment</h1>}
                {status === "confirmed" && <h1>Appointment confirmed</h1>}
                {status === "invalid" && <h1>Link unavailable</h1>}
            </main>
        </div>
    );
}
"""
    findings = rule.analyze_regex(
        "resources/js/pages/Public/AppointmentConfirmation/Show.tsx",
        content,
        facts,
    )
    assert findings == []


# ---------------------------------------------------------------------------
# 5. LongPageNoTocRule Tests
# ---------------------------------------------------------------------------

def test_long_page_no_toc_true_positive():
    rule = LongPageNoTocRule(RuleConfig())
    facts = Facts(project_path=".")
    content = """
export default function PrivacyGuide() {
    return (
        <article>
            <h1>Privacy Policy & Compliance Guide</h1>
            <h2>1. Overview</h2>
            <h2>2. Data Collection</h2>
            <h2>3. Patient Health Information</h2>
            <h2>4. Security Safeguards</h2>
            <h2>5. Access Control</h2>
            <h2>6. Retention Guidelines</h2>
            <h2>7. Contact Us</h2>
        </article>
    );
}
"""
    findings = rule.analyze_regex("resources/js/pages/Documentation/PrivacyGuide.tsx", content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "long-page-no-toc"


def test_long_page_no_toc_skips_spa_record_views_and_authenticated_layouts():
    rule = LongPageNoTocRule(RuleConfig())
    facts = Facts(project_path=".")

    # Claims/Show.tsx using AuthenticatedLayout with multiple section headings
    content = """
import AuthenticatedLayout from "@/layouts/AuthenticatedLayout";

export default function ClaimsShow({ claim }: Props) {
    return (
        <AuthenticatedLayout>
            <h1>Claim #{claim.id}</h1>
            <h2>Claim Details</h2>
            <h2>Patient Information</h2>
            <h2>Diagnosis Codes</h2>
            <h2>Service Lines</h2>
            <h2>Remittance Details</h2>
            <h2>Audit Trail</h2>
        </AuthenticatedLayout>
    );
}
"""
    assert rule.analyze_regex("resources/js/pages/Claims/Show.tsx", content, facts) == []
    assert rule.analyze_regex("resources/js/pages/Payments/Show.tsx", content, facts) == []


# ---------------------------------------------------------------------------
# 6. ApiResponseInconsistentShapeRule Tests
# ---------------------------------------------------------------------------

def test_api_response_inconsistent_shape_true_positive():
    rule = ApiResponseInconsistentShapeRule(RuleConfig())
    facts = Facts(project_path=".")
    controller_content = """<?php

namespace App\\Http\\Controllers;

class UserController extends Controller
{
    public function index()
    {
        return response()->json(['data' => User::all()]);
    }

    public function show(User $user)
    {
        return response()->json($user);
    }
}
"""
    findings = rule.analyze_ast("app/Http/Controllers/UserController.php", controller_content, facts)
    assert len(findings) == 1
    assert findings[0].rule_id == "api-response-inconsistent-shape"


def test_api_response_inconsistent_shape_skips_error_responses_alongside_wrapped():
    rule = ApiResponseInconsistentShapeRule(RuleConfig())
    facts = Facts(project_path=".")
    document_controller_content = """<?php

namespace App\\Http\\Controllers\\Clinic;

use App\\Http\\Controllers\\Controller;

class DocumentController extends Controller
{
    public function download(string $type)
    {
        if (! $this->isValid($type)) {
            return response()->json(['message' => 'Invalid document type.'], 422);
        }

        $pdf = $this->documents->downloadPdf($type);
        if ($pdf === null) {
            return response()->json(['message' => 'Document not found.'], 404);
        }

        return $pdf;
    }

    public function generate(string $type)
    {
        if (! $this->isValid($type)) {
            return response()->json(['message' => 'Invalid document type.'], 422);
        }

        $content = $this->documents->generate($type);
        return response()->json([
            'data' => base64_encode($content),
            'mime' => 'application/pdf',
        ]);
    }

    public function types()
    {
        return response()->json([
            'data' => [
                ['type' => 'prescription', 'label' => 'Prescription'],
            ],
        ]);
    }
}
"""
    findings = rule.analyze_ast(
        "app/Http/Controllers/Clinic/DocumentController.php",
        document_controller_content,
        facts,
    )
    assert findings == []

"""
Disposition Ledger Section 3 Regression Tests

Verifies false positive suppression and true positive detection across:
1. tenant-scope-enforcement (medical reference catalogs, route registrars, global models)
2. mass-assignment-risk (layered service delegation, explicit array literals vs. raw request pass-through)
3. webhook-signature-missing (internal admin retry/management endpoints vs. real webhook receivers)
4. authorization-missing-on-sensitive-reads (global reference catalog reads, user-scoped queries vs. unguarded sensitive reads)
"""

from __future__ import annotations

import pytest

from core.ruleset import RuleConfig
from rules.laravel.authorization_missing_on_sensitive_reads import (
    AuthorizationMissingOnSensitiveReadsRule,
)
from rules.laravel.mass_assignment_risk import MassAssignmentRiskRule
from rules.laravel.tenant_scope_enforcement import TenantScopeEnforcementRule
from rules.laravel.webhook_signature_missing import WebhookSignatureMissingRule
from schemas.facts import ClassInfo, Facts, MethodInfo, QueryUsage, RouteInfo


# -----------------------------------------------------------------------------
# 1. tenant-scope-enforcement
# -----------------------------------------------------------------------------

def test_tenant_scope_skips_medical_reference_catalogs():
    """AllergySubstance and Icd10Code are global reference datasets without clinic_id."""
    facts = Facts(project_path=".")
    facts.queries.extend([
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/AllergyController.php",
            line_number=222,
            method_name="index",
            model="AllergySubstance",
            method_chain="where->get",
        ),
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/Icd10Controller.php",
            line_number=95,
            method_name="search",
            model="Icd10Code",
            method_chain="where->limit->get",
        ),
    ])

    rule = TenantScopeEnforcementRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_tenant_scope_skips_route_facade_in_route_registrars():
    """Route registrars calling Route::middleware(...) should not be flagged as unscoped models."""
    facts = Facts(project_path=".")
    facts.queries.append(
        QueryUsage(
            file_path="app/Routing/RouteRegistrars/AuthRegistrar.php",
            line_number=18,
            method_name="map",
            model="Route",
            method_chain="middleware->group",
        ),
    )

    rule = TenantScopeEnforcementRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_tenant_scope_flags_unscoped_tenant_model():
    """Patient::all() in a clinic context must be flagged for missing tenant scope."""
    facts = Facts(project_path=".")
    facts.files = [
        "app/Http/Controllers/Clinic/PatientController.php",
        "app/Services/ClinicBillingService.php",
        "app/Repositories/ClinicPatientRepository.php",
        "app/Models/Clinic.php",
        "app/Models/Patient.php",
    ]
    facts.methods.append(
        MethodInfo(
            name="index",
            class_name="PatientController",
            class_fqcn="App\\Http\\Controllers\\Clinic\\PatientController",
            file_path="app/Http/Controllers/Clinic/PatientController.php",
            file_hash="deadbeef",
            line_start=10,
            line_end=70,
            loc=61,
            call_sites=["Patient::all()"],
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/PatientController.php",
            line_number=45,
            method_name="index",
            model="Patient",
            method_chain="all",
        ),
    )

    rule = TenantScopeEnforcementRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert len(findings) == 1
    assert findings[0].rule_id == "tenant-scope-enforcement"


# -----------------------------------------------------------------------------
# 2. mass-assignment-risk
# -----------------------------------------------------------------------------

def test_mass_assignment_skips_layered_service_delegation():
    """Delegating request payload to injected domain service is layered architecture, not Eloquent mass assignment."""
    facts = Facts(project_path=".")
    facts.methods.append(
        MethodInfo(
            name="store",
            class_name="FhirController",
            class_fqcn="App\\Http\\Controllers\\Api\\FhirController",
            file_path="app/Http/Controllers/Api/FhirController.php",
            file_hash="fhir123",
            line_start=30,
            line_end=40,
            call_sites=[
                "$this->patients->create($request->json()->all())",
            ],
        ),
    )

    rule = MassAssignmentRiskRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_api").findings
    assert findings == []


def test_mass_assignment_skips_explicit_array_with_unrelated_collection_all():
    """PaymentAllocation::create([...]) with array literal and unrelated $requestedMinor / collection->all() should not flag."""
    facts = Facts(project_path=".")
    facts.methods.append(
        MethodInfo(
            name="allocate",
            class_name="PaymentAllocationService",
            class_fqcn="App\\Services\\PaymentAllocationService",
            file_path="app/Services/PaymentAllocationService.php",
            file_hash="alloc123",
            line_start=200,
            line_end=260,
            call_sites=[
                "$requestedMinor = (int) $amount;",
                "PaymentAllocation::create(['payment_id' => $payment->id, 'allocated_minor' => $requestedMinor]);",
                "$allocations->all()",
            ],
        ),
    )

    rule = MassAssignmentRiskRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_mass_assignment_flags_raw_request_pass_through():
    """Direct Eloquent model mass creation from request input must be flagged."""
    facts = Facts(project_path=".")
    facts.methods.append(
        MethodInfo(
            name="store",
            class_name="UserController",
            class_fqcn="App\\Http\\Controllers\\UserController",
            file_path="app/Http/Controllers/UserController.php",
            file_hash="usr123",
            line_start=20,
            line_end=30,
            call_sites=[
                "User::create($request->all());",
            ],
        ),
    )

    rule = MassAssignmentRiskRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert len(findings) == 1
    assert findings[0].rule_id == "mass-assignment-risk"


# -----------------------------------------------------------------------------
# 3. webhook-signature-missing
# -----------------------------------------------------------------------------

def test_webhook_signature_skips_admin_retry_endpoints():
    """Internal admin retry endpoints replaying stored webhooks should not be flagged."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="BillingWebhooksController",
            fqcn="App\\Http\\Controllers\\BillingWebhooksController",
            file_path="app/Http/Controllers/BillingWebhooksController.php",
            file_hash="billweb1",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="retry",
            class_name="BillingWebhooksController",
            class_fqcn="App\\Http\\Controllers\\BillingWebhooksController",
            file_path="app/Http/Controllers/BillingWebhooksController.php",
            file_hash="billweb1",
            line_start=62,
            line_end=77,
            call_sites=[
                "$this->authorize('update', $event);",
                "$this->service->retryWithAudit($id, []);",
            ],
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="POST",
            uri="/billing/webhooks/{id}/retry",
            controller="BillingWebhooksController",
            action="retry",
            middleware=["web", "auth", "role:admin"],
            file_path="routes/web.php",
            line_number=55,
        ),
    )

    rule = WebhookSignatureMissingRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_webhook_signature_flags_unverified_external_webhook():
    """Unsigned external webhook receiver must be flagged."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="StripeWebhookController",
            fqcn="App\\Http\\Controllers\\StripeWebhookController",
            file_path="app/Http/Controllers/StripeWebhookController.php",
            file_hash="stripe1",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="handle",
            class_name="StripeWebhookController",
            class_fqcn="App\\Http\\Controllers\\StripeWebhookController",
            file_path="app/Http/Controllers/StripeWebhookController.php",
            file_hash="stripe1",
            line_start=15,
            line_end=30,
            call_sites=[
                "$this->service->process($request->all());",
            ],
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="POST",
            uri="/webhooks/stripe",
            controller="StripeWebhookController",
            action="handle",
            middleware=["api"],
            file_path="routes/api.php",
            line_number=12,
        ),
    )

    rule = WebhookSignatureMissingRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_api").findings
    assert len(findings) == 1
    assert findings[0].rule_id == "webhook-signature-missing"


# -----------------------------------------------------------------------------
# 4. authorization-missing-on-sensitive-reads
# -----------------------------------------------------------------------------

def test_authorization_missing_on_sensitive_reads_skips_global_plan_catalog():
    """Reading global subscription Plan catalog should not trigger IDOR/sensitive-read warnings."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="SalesLeadsController",
            fqcn="App\\Http\\Controllers\\SalesLeadsController",
            file_path="app/Http/Controllers/SalesLeadsController.php",
            file_hash="leads1",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="show",
            class_name="SalesLeadsController",
            class_fqcn="App\\Http\\Controllers\\SalesLeadsController",
            file_path="app/Http/Controllers/SalesLeadsController.php",
            file_hash="leads1",
            line_start=56,
            line_end=62,
            call_sites=[
                "$this->service->getPortalSalesLead($lead->id)",
                "Plan::query()->where('is_active', true)->get()",
            ],
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/SalesLeadsController.php",
            line_number=60,
            method_name="show",
            model="Plan",
            method_chain="query->where->get",
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/portal/sales-leads/{lead}",
            controller="SalesLeadsController",
            action="show",
            middleware=["web", "auth"],
            file_path="routes/web.php",
            line_number=88,
        ),
    )

    rule = AuthorizationMissingOnSensitiveReadsRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_authorization_missing_on_sensitive_reads_skips_user_scoped_query():
    """LoginHistory::where('user_id', $user->id) scopes records to the authenticated user."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="SessionController",
            fqcn="App\\Http\\Controllers\\Clinic\\SessionController",
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            file_hash="sess1",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="index",
            class_name="SessionController",
            class_fqcn="App\\Http\\Controllers\\Clinic\\SessionController",
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            file_hash="sess1",
            line_start=30,
            line_end=45,
            call_sites=[
                "$user = $request->user();",
                "LoginHistory::where('user_id', $user->id)",
                "$sessions = $this->getActiveSessions($user, session()->getId());",
            ],
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/SessionController.php",
            line_number=34,
            method_name="index",
            model="LoginHistory",
            method_chain="where->orderBy->limit->get",
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/clinic/sessions",
            controller="Clinic\\SessionController",
            action="index",
            middleware=["web", "auth"],
            file_path="routes/web.php",
            line_number=40,
        ),
    )

    rule = AuthorizationMissingOnSensitiveReadsRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert findings == []


def test_authorization_missing_on_sensitive_reads_flags_unguarded_sensitive_entity():
    """Reading Patient records by ID without policy/ability check in sensitive route must be flagged."""
    facts = Facts(project_path=".")
    facts.controllers.append(
        ClassInfo(
            name="PatientRecordController",
            fqcn="App\\Http\\Controllers\\Clinic\\PatientRecordController",
            file_path="app/Http/Controllers/Clinic/PatientRecordController.php",
            file_hash="patrec1",
        ),
    )
    facts.methods.append(
        MethodInfo(
            name="show",
            class_name="PatientRecordController",
            class_fqcn="App\\Http\\Controllers\\Clinic\\PatientRecordController",
            file_path="app/Http/Controllers/Clinic/PatientRecordController.php",
            file_hash="patrec1",
            line_start=20,
            line_end=35,
            call_sites=[
                "Patient::findOrFail($id);",
            ],
        ),
    )
    facts.queries.append(
        QueryUsage(
            file_path="app/Http/Controllers/Clinic/PatientRecordController.php",
            line_number=22,
            method_name="show",
            model="Patient",
            method_chain="findOrFail",
        ),
    )
    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/clinic/patients/{patient}",
            controller="Clinic\\PatientRecordController",
            action="show",
            middleware=["web", "auth", "verified"],
            file_path="routes/web.php",
            line_number=60,
        ),
    )

    rule = AuthorizationMissingOnSensitiveReadsRule(RuleConfig())
    findings = rule.run(facts, project_type="laravel_inertia_react").findings
    assert len(findings) == 1
    assert findings[0].rule_id == "authorization-missing-on-sensitive-reads"

"""Tests verifying false-positive suppression and true-positive detection for
CSRF verification, runtime frontend form payloads, form double submission,
and Inertia fetch usage.
"""
from __future__ import annotations

from pathlib import Path
import pytest

from core.ruleset import RuleConfig
from core.runtime_contracts import RuntimeContractAnalyzer
from rules.laravel.missing_csrf_token_verification import MissingCsrfTokenVerificationRule
from rules.react.form_double_submit import FormDoubleSubmitRule
from rules.react.inertia_form_uses_fetch import InertiaFormUsesFetchRule
from schemas.facts import ClassInfo, Facts, MethodInfo, RouteInfo


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _class(name: str, fqinternal: str, file_path: str) -> ClassInfo:
    return ClassInfo(name=name, fqcn=fqinternal, file_path=file_path, file_hash="abc123", line_start=1, line_end=80)


def _method(name: str, cls: ClassInfo, parameters: list[str] | None = None) -> MethodInfo:
    return MethodInfo(
        name=name,
        class_name=cls.name,
        class_fqcn=cls.fqcn,
        file_path=cls.file_path,
        file_hash="abc123",
        line_start=1,
        line_end=80,
        parameters=parameters or [],
    )


def _route(method: str, uri: str, name: str | None = None, action: str = "store", middleware: list[str] | None = None, file_path: str = "routes/web.php") -> RouteInfo:
    return RouteInfo(
        method=method,
        uri=uri,
        name=name,
        controller="App\\Http\\Controllers\\UserController",
        action=action,
        file_path=file_path,
        line_number=3,
        middleware=middleware or ["web"],
    )


# ===========================================================================
# 1. Missing CSRF Token Verification Tests
# ===========================================================================

def test_missing_csrf_recognizes_invokable_route_registrars(tmp_path: Path) -> None:
    """Invokable registrar classes instantiated in routes/web.php inherit web middleware (CSRF)."""
    rule = MissingCsrfTokenVerificationRule(RuleConfig())

    routes_web = tmp_path / "routes/web.php"
    admin_reg = tmp_path / "app/Http/Routes/AdminRegistrar.php"
    _write(
        routes_web,
        """<?php
use App\\Http\\Routes\\AdminRegistrar;

Route::middleware(['web'])->group(function () {
    (new AdminRegistrar)();
});
""",
    )
    _write(
        admin_reg,
        """<?php
namespace App\\Http\\Routes;
use Illuminate\\Support\\Facades\\Route;

class AdminRegistrar
{
    public function __invoke(): void
    {
        Route::post('/users/update', [UserController::class, 'update']);
    }
}
""",
    )

    route = RouteInfo(
        method="POST",
        uri="/users/update",
        action="UserController@update",
        file_path="app/Http/Routes/AdminRegistrar.php",
        line_number=8,
        middleware=["auth"],
    )
    facts = Facts(project_path=str(tmp_path), routes=[route])

    findings = rule.analyze(facts)
    # AdminRegistrar is invoked from routes/web.php, so web group CSRF covers it
    assert findings == [], f"Expected 0 findings, got: {[f.title for f in findings]}"


def test_missing_csrf_recognizes_api_route_includes_and_webhooks(tmp_path: Path) -> None:
    """Routes included via routes/api.php or with signature verification middlewares are exempt from session CSRF."""
    rule = MissingCsrfTokenVerificationRule(RuleConfig())

    routes_api = tmp_path / "routes/api.php"
    routes_fhir = tmp_path / "routes/fhir.php"
    _write(routes_api, "<?php require __DIR__ . '/fhir.php';\n")
    _write(routes_fhir, "<?php Route::post('/fhir/r4/Patient', [FhirPatientController::class, 'store']);\n")

    fhir_route = RouteInfo(
        method="POST",
        uri="/fhir/r4/Patient",
        action="FhirPatientController@store",
        file_path="routes/fhir.php",
        line_number=1,
        middleware=[],
    )
    webhook_route = RouteInfo(
        method="POST",
        uri="/stripe/webhook",
        action="WebhookController@handle",
        file_path="routes/webhooks.php",
        line_number=1,
        middleware=["stripe.signature"],
    )

    facts = Facts(project_path=str(tmp_path), routes=[fhir_route, webhook_route])
    findings = rule.analyze(facts)
    assert findings == [], f"Expected 0 findings, got: {[f.title for f in findings]}"


def test_missing_csrf_flags_genuine_unprotected_web_post(tmp_path: Path) -> None:
    """An unincluded route file with session auth but no CSRF protection is flagged."""
    rule = MissingCsrfTokenVerificationRule(RuleConfig())

    unprotected_route = RouteInfo(
        method="POST",
        uri="/standalone/submit",
        action="PublicController@submit",
        file_path="routes/standalone.php",
        line_number=5,
        middleware=["auth:web"],
    )
    facts = Facts(project_path=str(tmp_path), routes=[unprotected_route])
    findings = rule.analyze(facts)
    assert len(findings) == 1
    assert "CSRF" in findings[0].title or "csrf" in findings[0].description.lower()


# ===========================================================================
# 2. Runtime Frontend Form Payload Tests
# ===========================================================================

def test_runtime_contract_filters_inertia_visit_options_and_ziggy_route_params(tmp_path: Path) -> None:
    """Inertia visit options (preserveScroll, onSuccess, etc.) and Ziggy route params are not treated as body fields."""
    controller = _class("PatientController", "App\\Http\\Controllers\\PatientController", "app/Http/Controllers/PatientController.php")
    form_request = _class("UpdatePatientRequest", "App\\Http\\Requests\\UpdatePatientRequest", "app/Http/Requests/UpdatePatientRequest.php")
    page = "resources/js/Pages/Patients/Edit.tsx"

    _write(
        tmp_path / controller.file_path,
        """<?php
class PatientController {
    public function update(UpdatePatientRequest $request, Patient $patient) {}
}
""",
    )
    _write(
        tmp_path / form_request.file_path,
        """<?php
class UpdatePatientRequest {
    public function rules(): array {
        return [
            'name' => ['required', 'string'],
            'email' => ['required', 'email'],
            'status' => ['required', 'in:active,inactive'],
        ];
    }
}
""",
    )
    _write(
        tmp_path / page,
        """import { useForm } from '@inertiajs/react';

export default function EditPatient({ patient }) {
    const form = useForm({
        name: '',
        email: '',
        status: 'active'
    });

    const handleSubmit = (e) => {
        e.preventDefault();
        form.post(route('patients.update', { patient: patient.id }), {
            preserveScroll: true,
            preserveState: true,
            onSuccess: () => console.log('success'),
            onError: () => console.log('error')
        });
    };

    return <form onSubmit={handleSubmit}><button type="submit">Save</button></form>;
}
""",
    )

    facts = Facts(
        project_path=str(tmp_path),
        files=[controller.file_path, form_request.file_path, page],
        classes=[controller, form_request],
        controllers=[controller],
        form_requests=[form_request],
        methods=[_method("update", controller, ["UpdatePatientRequest $request", "Patient $patient"])],
        routes=[
            RouteInfo(
                method="POST",
                uri="patients/{patient}",
                name="patients.update",
                controller=controller.fqcn,
                action="update",
                file_path="routes/web.php",
                line_number=3,
                middleware=["web"],
            )
        ],
    )

    _, findings = RuntimeContractAnalyzer().analyze(facts=facts, project_path=str(tmp_path), mode="static")
    form_findings = [f for f in findings if f.rule_id == "runtime-frontend-form-payload"]
    assert form_findings == [], f"Expected 0 findings, got: {[f.title + ' ' + f.description for f in form_findings]}"


def test_runtime_contract_flags_genuine_missing_form_field(tmp_path: Path) -> None:
    """When a required backend FormRequest field is completely missing from frontend form, flag it."""
    controller = _class("ItemController", "App\\Http\\Controllers\\ItemController", "app/Http/Controllers/ItemController.php")
    form_request = _class("StoreItemRequest", "App\\Http\\Requests\\StoreItemRequest", "app/Http/Requests/StoreItemRequest.php")
    page = "resources/js/Pages/Items/Create.tsx"

    _write(
        tmp_path / controller.file_path,
        """<?php
class ItemController {
    public function store(StoreItemRequest $request) {}
}
""",
    )
    _write(
        tmp_path / form_request.file_path,
        """<?php
class StoreItemRequest {
    public function rules(): array {
        return [
            'title' => ['required', 'string'],
            'mandatory_code' => ['required', 'string'],
        ];
    }
}
""",
    )
    _write(
        tmp_path / page,
        """import { useForm } from '@inertiajs/react';

export default function CreateItem() {
    const form = useForm({
        title: ''
    });
    const submit = () => form.post(route('items.store'));
    return <form onSubmit={submit}><button type="submit">Submit</button></form>;
}
""",
    )

    facts = Facts(
        project_path=str(tmp_path),
        files=[controller.file_path, form_request.file_path, page],
        classes=[controller, form_request],
        controllers=[controller],
        form_requests=[form_request],
        methods=[_method("store", controller, ["StoreItemRequest $request"])],
        routes=[
            RouteInfo(
                method="POST",
                uri="items",
                name="items.store",
                controller=controller.fqcn,
                action="store",
                file_path="routes/web.php",
                line_number=3,
                middleware=["web"],
            )
        ],
    )

    _, findings = RuntimeContractAnalyzer().analyze(facts=facts, project_path=str(tmp_path), mode="static")
    missing = [f for f in findings if f.rule_id == "runtime-frontend-form-payload" and "mandatory_code" in f.description]
    assert len(missing) == 1


# ===========================================================================
# 3. Form Double Submit Tests
# ===========================================================================

def test_form_double_submit_recognizes_loading_prop_and_namespaced_processing() -> None:
    """Buttons with loading props or disabled bound to custom useForm processing are recognized as protected."""
    rule = FormDoubleSubmitRule()
    facts = Facts(project_path=".")

    code_with_loading = """
import { useForm } from '@inertiajs/react';
import { Button } from '@/Components/UI';

export default function OrderForm() {
    const { data, setData, post, processing } = useForm({});
    return (
        <form onSubmit={(e) => { e.preventDefault(); post('/orders'); }}>
            <Button type="submit" loading={processing}>Order</Button>
        </form>
    );
}
"""

    code_with_namespaced_processing = """
import { useForm } from '@inertiajs/react';

export default function TransferForm() {
    const transfer = useForm({});
    return (
        <form onSubmit={(e) => { e.preventDefault(); transfer.post('/transfer'); }}>
            <button type="submit" disabled={transfer.processing}>Transfer</button>
        </form>
    );
}
"""

    findings1 = rule.analyze_regex("resources/js/Pages/OrderForm.tsx", code_with_loading, facts)
    findings2 = rule.analyze_regex("resources/js/Pages/TransferForm.tsx", code_with_namespaced_processing, facts)

    assert findings1 == [], f"Expected 0 findings for loading prop, got {len(findings1)}"
    assert findings2 == [], f"Expected 0 findings for namespaced processing, got {len(findings2)}"


def test_form_double_submit_flags_unguarded_form() -> None:
    """An async form with no disable/loading guard on submit button is flagged."""
    rule = FormDoubleSubmitRule()
    facts = Facts(project_path=".")

    code_unguarded = """
export default function UnguardedForm() {
    const handleSubmit = async (e) => {
        e.preventDefault();
        await fetch('/api/submit', { method: 'POST' });
    };
    return (
        <form onSubmit={handleSubmit}>
            <button type="submit">Submit</button>
        </form>
    );
}
"""
    findings = rule.analyze_regex("resources/js/Pages/UnguardedForm.tsx", code_unguarded, facts)
    assert len(findings) == 1
    assert "disabled" in findings[0].title.lower() or "submitting" in findings[0].title.lower()


# ===========================================================================
# 4. Inertia Form Uses Fetch Tests
# ===========================================================================

def test_inertia_form_uses_fetch_exempts_json_response_consumption() -> None:
    """Forms using fetch to parse JSON responses (e.g. token rotation) are intentional API flows and exempted."""
    rule = InertiaFormUsesFetchRule(RuleConfig())
    facts = Facts(project_path=".")

    code_with_json_response = """
export default function TokenRotationForm() {
    const [token, setToken] = useState('');
    const handleRotate = async (e) => {
        e.preventDefault();
        const res = await fetch('/admin/tokens/rotate', { method: 'POST' });
        const data = await res.json();
        setToken(data.new_token);
    };
    return (
        <form onSubmit={handleRotate}>
            <button type="submit">Rotate Token</button>
        </form>
    );
}
"""
    findings = rule.analyze_regex("resources/js/Pages/TokenRotationForm.tsx", code_with_json_response, facts)
    assert findings == [], f"Expected 0 findings for direct JSON response consumption, got {len(findings)}"


def test_inertia_form_uses_fetch_flags_plain_form_post() -> None:
    """A standard form mutating a page route via raw fetch without using useForm is flagged."""
    rule = InertiaFormUsesFetchRule(RuleConfig())
    facts = Facts(project_path=".")

    code_plain = """
export default function SimpleForm() {
    const handleSubmit = (e) => {
        e.preventDefault();
        fetch('/profile/update', {
            method: 'POST',
            body: JSON.stringify({ name: 'John' }),
        });
    };
    return (
        <form onSubmit={handleSubmit}>
            <button type="submit">Save</button>
        </form>
    );
}
"""
    findings = rule.analyze_regex("resources/js/Pages/SimpleForm.tsx", code_plain, facts)
    assert len(findings) == 1
    assert "inertia" in findings[0].title.lower() or "inertia" in findings[0].description.lower()

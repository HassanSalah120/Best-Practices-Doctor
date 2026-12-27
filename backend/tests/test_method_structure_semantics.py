from __future__ import annotations

from analysis.method_semantics import analyze_method_structure, MethodStructure
from schemas.facts import MethodInfo
from schemas.metrics import MethodMetrics


def test_multiline_statement_does_not_inflate_executable_statements():
    # Multi-line statement formatting (like Prettier/PHP-CS-Fixer) should be treated as 1 statement
    source = """public function formatInvoice($patient, $invoice, $claim)
    {
        $result = $this->billingService->calculate(
            $patient,
            $invoice,
            $claim,
            'standard_tax'
        );
        return $result;
    }"""
    method = MethodInfo(
        name="formatInvoice",
        class_name="InvoiceService",
        file_path="app/Services/InvoiceService.php",
        file_hash="h1",
        line_start=1,
        line_end=10,
        loc=10,
    )
    metrics = MethodMetrics(
        method_fqn="InvoiceService::formatInvoice",
        file_path="app/Services/InvoiceService.php",
        cyclomatic_complexity=1,
        cognitive_complexity=0,
    )

    structure = analyze_method_structure(source, method, metrics)
    assert structure.physical_loc == 10
    # $result = ... and return $result -> 2 executable statements
    assert structure.executable_statement_count == 2
    assert structure.active_expression_count >= 1
    assert "billingservice" in structure.collaborators


def test_active_expressions_inside_array_keys_are_counted_as_executable():
    # As required: 'balance' => $billing->calculateBalance($patient) is NOT pure declarative
    source = """public function buildDashboardPayload($patient)
    {
        return [
            'id' => $patient->id,
            'name' => $patient->name,
            'balance' => $this->billingService->calculateBalance($patient),
            'claims' => $this->insuranceService->getPendingClaims($patient),
        ];
    }"""
    method = MethodInfo(
        name="buildDashboardPayload",
        class_name="DashboardService",
        file_path="app/Services/DashboardService.php",
        file_hash="h2",
        line_start=1,
        line_end=9,
        loc=9,
    )
    structure = analyze_method_structure(source, method)
    # 2 pure declarative entries ('id', 'name')
    assert structure.declarative_entry_count >= 2
    # 2 active expressions ('balance', 'claims')
    assert structure.active_expression_count >= 2
    assert structure.executable_statement_count >= 2
    assert "billingservice" in structure.collaborators
    assert "insuranceservice" in structure.collaborators


def test_pure_inertia_props_identified_as_declarative_assembly():
    source = """public function share(Request $request): array
    {
        return [
            'auth' => [
                'user' => $request->user()?->only('id', 'name', 'email'),
            ],
            'flash' => [
                'success' => fn () => $request->session()->get('success'),
                'error' => fn () => $request->session()->get('error'),
            ],
            'clinic' => [
                'id' => $request->clinic_id,
                'name' => $request->clinic_name,
                'status' => 'active',
            ],
        ];
    }"""
    method = MethodInfo(
        name="share",
        class_name="HandleInertiaRequests",
        file_path="app/Http/Middleware/HandleInertiaRequests.php",
        file_hash="h3",
        line_start=1,
        line_end=18,
        loc=18,
    )
    structure = analyze_method_structure(source, method)
    assert structure.declarative_ratio >= 0.65
    assert structure.is_declarative_assembly is True

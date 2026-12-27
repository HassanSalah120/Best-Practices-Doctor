from __future__ import annotations

from analysis.class_structure import analyze_class_structure
from schemas.facts import ClassInfo, Facts, MethodInfo
from schemas.metrics import MethodMetrics


def test_constructor_promoted_properties_not_double_counted_as_mutable_state():
    facts = Facts(project_path=".")
    cls = ClassInfo(
        name="PaymentCoordinator",
        fqcn="App\\Services\\PaymentCoordinator",
        file_path="app/Services/PaymentCoordinator.php",
        file_hash="pc1",
        line_start=1,
        line_end=150,
        properties=["$payments", "$ledger", "$audit", "$cachedToken"],
    )
    facts.classes.append(cls)

    # Constructor with 3 promoted properties + 1 normal state property
    constructor = MethodInfo(
        name="__construct",
        class_name="PaymentCoordinator",
        class_fqcn="App\\Services\\PaymentCoordinator",
        file_path="app/Services/PaymentCoordinator.php",
        file_hash="pc1",
        line_start=10,
        line_end=18,
        loc=9,
        parameters=[
            "private PaymentService $payments",
            "private LedgerInterface $ledger",
            "private AuditService $audit",
        ],
    )
    facts.methods.append(constructor)

    cs = analyze_class_structure(cls, facts)
    # 3 injected dependencies
    assert cs.dependencies == 3
    # $cachedToken is the only non-promoted property
    assert cs.mutable_state_properties == 1


def test_dampener_does_not_suppress_sprawling_class_with_high_declarative_ratio():
    # A class with 30 methods, 12 dependencies, but lots of arrays should NOT be suppressed by dampener
    facts = Facts(project_path=".")
    cls = ClassInfo(
        name="GiantOrchestratorWithArrays",
        fqcn="App\\Services\\GiantOrchestratorWithArrays",
        file_path="app/Services/GiantOrchestratorWithArrays.php",
        file_hash="go1",
        line_start=1,
        line_end=1000,
    )
    facts.classes.append(cls)

    # 12 dependencies
    params = [f"private Service{i} $service{i}" for i in range(12)]
    facts.methods.append(
        MethodInfo(
            name="__construct",
            class_name="GiantOrchestratorWithArrays",
            class_fqcn="App\\Services\\GiantOrchestratorWithArrays",
            file_path="app/Services/GiantOrchestratorWithArrays.php",
            file_hash="go1",
            line_start=10,
            line_end=25,
            parameters=params,
        )
    )
    # 26 methods
    for i in range(26):
        facts.methods.append(
            MethodInfo(
                name=f"method{i}",
                class_name="GiantOrchestratorWithArrays",
                class_fqcn="App\\Services\\GiantOrchestratorWithArrays",
                file_path="app/Services/GiantOrchestratorWithArrays.php",
                file_hash="go1",
                line_start=30 + i * 10,
                line_end=38 + i * 10,
                visibility="public",
            )
        )

    cs = analyze_class_structure(cls, facts)
    assert cs.dependencies == 12
    assert cs.total_methods == 27
    # Even if declarative_ratio is high, dampener must NOT qualify because deps >= 8 and total_methods >= 25
    assert cs.dampener_qualifies is False
    assert cs.responsibility_signals["dependencies"] is True
    assert cs.responsibility_signals["total_methods"] is True

from __future__ import annotations

from core.ruleset import RuleConfig
from rules.php.complexity import HighComplexityRule
from schemas.facts import Facts, MethodInfo
from schemas.finding import Severity
from schemas.metrics import MethodMetrics


def test_flat_decision_paths_downgraded_to_low_severity():
    # As requested by user: CC = 17, Cognitive = 6, Nesting = 1, Loops = 0
    # Must NOT be classified as HIGH! Must be classified as LOW path advisory.
    facts = Facts(project_path=".")
    method = MethodInfo(
        name="handleOptions",
        class_name="OptionService",
        class_fqcn="App\\Services\\OptionService",
        file_path="app/Services/OptionService.php",
        file_hash="opt1",
        line_start=1,
        line_end=40,
        loc=40,
    )
    facts.methods.append(method)

    metrics = {
        "App\\Services\\OptionService::handleOptions": MethodMetrics(
            method_fqn="App\\Services\\OptionService::handleOptions",
            file_path="app/Services/OptionService.php",
            cyclomatic_complexity=17,
            cognitive_complexity=6,
            nesting_depth=1,
            loop_count=0,
        )
    }

    rule = HighComplexityRule(RuleConfig(thresholds={"max_cyclomatic": 10}))
    res = rule.run(facts, metrics=metrics, project_type="")
    findings = [f for f in res.findings if f.rule_id == "high-complexity"]
    assert len(findings) == 1
    assert findings[0].severity == Severity.LOW
    assert "flat sequential branches" in findings[0].description


def test_deeply_nested_complexity_retained_as_high_severity():
    facts = Facts(project_path=".")
    method = MethodInfo(
        name="complexOperation",
        class_name="WorkflowEngine",
        class_fqcn="App\\Services\\WorkflowEngine",
        file_path="app/Services/WorkflowEngine.php",
        file_hash="we1",
        line_start=1,
        line_end=80,
        loc=80,
    )
    facts.methods.append(method)

    metrics = {
        "App\\Services\\WorkflowEngine::complexOperation": MethodMetrics(
            method_fqn="App\\Services\\WorkflowEngine::complexOperation",
            file_path="app/Services/WorkflowEngine.php",
            cyclomatic_complexity=18,
            cognitive_complexity=22,
            nesting_depth=4,
            loop_count=2,
            conditional_count=6,
        )
    }

    rule = HighComplexityRule(RuleConfig(thresholds={"max_cyclomatic": 10}))
    res = rule.run(facts, metrics=metrics, project_type="")
    findings = [f for f in res.findings if f.rule_id == "high-complexity"]
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


def test_form_request_validation_hook_is_suppressed():
    facts = Facts(project_path=".")
    method = MethodInfo(
        name="withValidator",
        class_name="StorePatientRequest",
        class_fqcn="App\\Http\\Requests\\StorePatientRequest",
        file_path="app/Http/Requests/StorePatientRequest.php",
        file_hash="req1",
        line_start=20,
        line_end=45,
        loc=25,
    )
    facts.methods.append(method)

    # 12 conditional rules added flatly to validator
    metrics = {
        "App\\Http\\Requests\\StorePatientRequest::withValidator": MethodMetrics(
            method_fqn="App\\Http\\Requests\\StorePatientRequest::withValidator",
            file_path="app/Http/Requests/StorePatientRequest.php",
            cyclomatic_complexity=12,
            cognitive_complexity=4,
            nesting_depth=1,
            loop_count=0,
        )
    }

    rule = HighComplexityRule(RuleConfig(thresholds={"max_cyclomatic": 10}))
    res = rule.run(facts, metrics=metrics, project_type="")
    # Flat conditional validation wiring must be suppressed
    assert len(res.findings) == 0

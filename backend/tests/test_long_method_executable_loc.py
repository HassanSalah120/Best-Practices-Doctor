from __future__ import annotations

from core.ruleset import RuleConfig
from rules.php.long_method import LongMethodRule
from schemas.facts import Facts, MethodInfo
from schemas.metrics import MethodMetrics


def test_declarative_array_builder_is_suppressed(tmp_path):
    project = tmp_path / "proj"
    project.mkdir(parents=True)
    src_file = project / "app" / "Actions" / "BuildInertiaDataAction.php"
    src_file.parent.mkdir(parents=True)

    # 60 physical lines of array mapping
    array_entries = "\n".join([f"            'key_{i}' => $user->field_{i}," for i in range(50)])
    code = f"""<?php
namespace App\\Actions;
class BuildInertiaDataAction
{{
    public function buildUserData($user)
    {{
        return [
{array_entries}
        ];
    }}
}}
"""
    src_file.write_text(code, encoding="utf-8")

    facts = Facts(project_path=str(project))
    facts.methods.append(
        MethodInfo(
            name="buildUserData",
            class_name="BuildInertiaDataAction",
            class_fqcn="App\\Actions\\BuildInertiaDataAction",
            file_path="app/Actions/BuildInertiaDataAction.php",
            file_hash="b1",
            line_start=5,
            line_end=60,
            loc=56,
        )
    )

    metrics = {
        "App\\Actions\\BuildInertiaDataAction::buildUserData": MethodMetrics(
            method_fqn="App\\Actions\\BuildInertiaDataAction::buildUserData",
            file_path="app/Actions/BuildInertiaDataAction.php",
            cyclomatic_complexity=1,
            cognitive_complexity=0,
        )
    }

    rule = LongMethodRule(RuleConfig(thresholds={"max_lines": 50}))
    res = rule.run(facts, metrics=metrics, project_type="")
    # Declarative array builders must NOT be flagged as long methods
    assert len(res.findings) == 0


def test_dense_procedural_workflow_with_collaborators_is_flagged(tmp_path):
    project = tmp_path / "proj"
    project.mkdir(parents=True)
    src_file = project / "app" / "Services" / "SettlementService.php"
    src_file.parent.mkdir(parents=True)

    # 65 physical lines of dense procedural operations calling many collaborators
    calls = "\n".join([
        f"        $this->collaborator{i}->executeOperation($invoice, $payment);"
        for i in range(10)
    ])
    code = f"""<?php
namespace App\\Services;
class SettlementService
{{
    public function refundPayment($invoice, $payment)
    {{
        $invoice->save();
{calls}
        $payment->delete();
        return true;
    }}
}}
"""
    src_file.write_text(code, encoding="utf-8")

    facts = Facts(project_path=str(project))
    facts.methods.append(
        MethodInfo(
            name="refundPayment",
            class_name="SettlementService",
            class_fqcn="App\\Services\\SettlementService",
            file_path="app/Services/SettlementService.php",
            file_hash="ss1",
            line_start=5,
            line_end=68,
            loc=64,
        )
    )

    metrics = {
        "App\\Services\\SettlementService::refundPayment": MethodMetrics(
            method_fqn="App\\Services\\SettlementService::refundPayment",
            file_path="app/Services/SettlementService.php",
            cyclomatic_complexity=4,
            cognitive_complexity=4,
        )
    }

    rule = LongMethodRule(RuleConfig(thresholds={"max_lines": 50}))
    res = rule.run(facts, metrics=metrics, project_type="")
    # Procedural workflow with many collaborators MUST be flagged even at 64 LOC
    findings = [f for f in res.findings if f.rule_id == "long-method"]
    assert len(findings) == 1
    assert findings[0].severity.value in ("high", "medium")

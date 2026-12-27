from __future__ import annotations

from core.ruleset import RuleConfig
from rules.php.god_class import GodClassRule
from schemas.facts import ClassInfo, Facts, MethodInfo


def test_god_class_flags_class_with_few_public_methods_but_massive_internal_sprawl():
    # As requested by user:
    # 3 public methods, 27 private methods, 14 injected services, 900 LOC
    # MUST be flagged as a God Class!
    facts = Facts(project_path=".")
    cls = ClassInfo(
        name="MassiveInternalSprawlService",
        fqcn="App\\Services\\MassiveInternalSprawlService",
        file_path="app/Services/MassiveInternalSprawlService.php",
        file_hash="mis1",
        line_start=1,
        line_end=900,
    )
    facts.classes.append(cls)

    # 14 injected dependencies in constructor
    params = [f"private DependencyService{i} $dep{i}" for i in range(14)]
    facts.methods.append(
        MethodInfo(
            name="__construct",
            class_name="MassiveInternalSprawlService",
            class_fqcn="App\\Services\\MassiveInternalSprawlService",
            file_path="app/Services/MassiveInternalSprawlService.php",
            file_hash="mis1",
            line_start=10,
            line_end=26,
            parameters=params,
        )
    )

    # 3 public methods
    for i in range(3):
        facts.methods.append(
            MethodInfo(
                name=f"publicAction{i}",
                class_name="MassiveInternalSprawlService",
                class_fqcn="App\\Services\\MassiveInternalSprawlService",
                file_path="app/Services/MassiveInternalSprawlService.php",
                file_hash="mis1",
                line_start=30 + i * 20,
                line_end=45 + i * 20,
                visibility="public",
            )
        )

    # 27 private methods
    for i in range(27):
        facts.methods.append(
            MethodInfo(
                name=f"privateHelper{i}",
                class_name="MassiveInternalSprawlService",
                class_fqcn="App\\Services\\MassiveInternalSprawlService",
                file_path="app/Services/MassiveInternalSprawlService.php",
                file_hash="mis1",
                line_start=100 + i * 25,
                line_end=120 + i * 25,
                visibility="private",
            )
        )

    rule = GodClassRule(RuleConfig(thresholds={"max_loc": 300, "max_methods": 20}))
    res = rule.run(facts, project_type="")
    findings = [f for f in res.findings if f.rule_id == "god-class"]
    assert len(findings) == 1
    assert findings[0].severity.value == "high"


def test_god_class_does_not_flag_focused_single_purpose_classes():
    facts = Facts(project_path=".")
    # Single-action Action class with 315 LOC and 1 public execute method
    cls = ClassInfo(
        name="TransitionInsuranceClaimStatusAction",
        fqcn="App\\Actions\\Insurance\\TransitionInsuranceClaimStatusAction",
        file_path="app/Actions/Insurance/TransitionInsuranceClaimStatusAction.php",
        file_hash="act1",
        line_start=1,
        line_end=315,
    )
    facts.classes.append(cls)

    facts.methods.append(
        MethodInfo(
            name="execute",
            class_name="TransitionInsuranceClaimStatusAction",
            class_fqcn="App\\Actions\\Insurance\\TransitionInsuranceClaimStatusAction",
            file_path="app/Actions/Insurance/TransitionInsuranceClaimStatusAction.php",
            file_hash="act1",
            line_start=30,
            line_end=90,
            visibility="public",
        )
    )

    rule = GodClassRule(RuleConfig(thresholds={"max_loc": 300, "max_methods": 20}))
    res = rule.run(facts, project_type="")
    assert not any(f.rule_id == "god-class" for f in res.findings)

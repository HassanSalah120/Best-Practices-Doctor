from __future__ import annotations

from core.ruleset import Ruleset
from core.scoring import ScoringEngine
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity


def _sample_finding(
    rule_id: str,
    severity: Severity,
    category: Category,
    file: str = "app/Http/Controllers/OrderController.php",
    line: int = 15,
    classification: FindingClassification = FindingClassification.DEFECT,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        file=file,
        line_start=line,
        title=f"{rule_id} title",
        description=f"{rule_id} description",
        why_it_matters="Impacts stability",
        suggested_fix="Fix the issue",
        category=category,
        severity=severity,
        classification=classification,
        confidence=0.9,
    )


def test_score_contract_overall_equality():
    """Verify that report.scores.overall and report.score.overall are strictly equal."""
    findings = [
        _sample_finding("authorization-bypass-risk", Severity.CRITICAL, Category.SECURITY),
        _sample_finding("raw-query-risk", Severity.HIGH, Category.SECURITY),
        _sample_finding("controller-business-logic", Severity.MEDIUM, Category.ARCHITECTURE),
        _sample_finding("n-plus-one-query", Severity.HIGH, Category.PERFORMANCE),
        _sample_finding("no-closure-routes", Severity.LOW, Category.LARAVEL_BEST_PRACTICE),
    ]
    facts = Facts(
        project_path="d:/dummy/project",
        files=["app/Http/Controllers/OrderController.php"],
    )
    ruleset = Ruleset.load_default()
    engine = ScoringEngine(ruleset)

    report = engine.generate_report(
        job_id="job_contract_123",
        project_path="d:/dummy/project",
        findings=findings,
        facts=facts,
        ruleset_path=None,
        rules_executed=[
            "authorization-bypass-risk",
            "raw-query-risk",
            "controller-business-logic",
            "n-plus-one-query",
            "no-closure-routes",
        ],
    )

    # 1. Authoritative score equality
    assert round(report.scores.overall) == report.score.overall, (
        f"Contradictory scores: scores.overall={report.scores.overall}, score.overall={report.score.overall}"
    )

    # 2. Category breakdown contains all evaluated categories
    assert len(report.category_breakdown) > 0
    assert "security" in report.category_breakdown
    assert "architecture" in report.category_breakdown
    assert "performance" in report.category_breakdown
    assert "laravel_best_practice" in report.category_breakdown

    sec_score = report.category_breakdown["security"]
    assert sec_score.finding_count == 2
    assert sec_score.score is not None
    assert sec_score.score < 100.0

    # 3. Action plan is populated with stable IDs and priorities
    assert len(report.action_plan) >= 4
    for action in report.action_plan:
        assert action.id.startswith("action_")
        assert action.priority > 0
        assert action.max_severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW}
        assert len(action.finding_fingerprints) > 0
        assert len(action.files) > 0

    # 4. Triage plan is populated
    assert len(report.triage_plan) >= 4
    for item in report.triage_plan:
        assert item.id.startswith("triage_")
        assert item.recommendation in {"fix_now", "schedule_next", "ignore_safely_candidate"}
        assert 0.0 <= item.triage_score <= 100.0

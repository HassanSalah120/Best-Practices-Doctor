"""
Tests for Evidence-Based Fact Status, Rule Abstention, and Signal Diagnostics (Q4.5 - Q4.8, Q4.9-Q4.12).
"""
import pytest
from core.rule_engine import EngineResult, RuleEngine
from core.ruleset import RuleConfig, Ruleset
from rules.base import Rule, RuleResult
from schemas.facts import FactEvidence, Facts, FactStatus
from schemas.finding import Category, Finding, FindingClassification, Severity


class DummyRouteRule(Rule):
    """Test rule requiring valid route evidence."""
    id = "test-dummy-route-audit"
    name = "Dummy Route Audit"
    category = Category.SECURITY
    severity = Severity.HIGH
    description = "Audit routes for security"
    why_it_matters = "Routes must be secure"
    required_facts = ["routes"]
    evidence_needed = ["routes"]

    def analyze(self, facts: Facts, metrics=None) -> list[Finding]:
        findings = []
        for route in facts.routes:
            if "admin" in route.uri and "auth" not in route.middleware:
                findings.append(
                    self.create_finding(
                        title="Unprotected Admin Route",
                        file=route.file_path,
                        line_start=route.line_number,
                        description=f"Route {route.uri} has no auth middleware",
                        why_it_matters="Admin routes must be protected",
                        suggested_fix="Add auth middleware to admin route",
                        evidence_signals=[f"Route: {route.uri}", "Missing middleware: auth"],
                    )
                )
        return findings


class DummyAstRuleWithRegexAlias(Rule):
    """Test AST rule that provides backwards-compatible analyze_regex alias."""
    id = "test-dummy-ast-rule"
    name = "Dummy AST Rule"
    category = Category.ACCESSIBILITY
    severity = Severity.MEDIUM
    type = "ast"
    regex_file_extensions = [".tsx", ".jsx"]

    def analyze(self, facts: Facts, metrics=None) -> list[Finding]:
        return []

    def analyze_ast(self, file_path: str, content: str, facts: Facts, metrics=None) -> list[Finding]:
        findings = []
        if "<button>" in content:
            findings.append(
                self.create_finding(
                    title="Button missing label",
                    file=file_path,
                    line_start=1,
                    description="Button must have accessible text",
                    why_it_matters="A11y compliance",
                    suggested_fix="Add accessible text to button",
                    evidence_signals=["<button> detected without text"],
                )
            )
        return findings

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics=None) -> list[Finding]:
        # Backwards compatibility alias
        return self.analyze_ast(file_path, content, facts, metrics)


def test_fact_status_representation():
    """Q4.5: Important facts are represented as present, absent, unknown, unsupported, or parser_error."""
    facts = Facts(project_path=".")

    # Default status is unknown
    assert facts.get_fact_status("routes") == FactStatus.UNKNOWN

    # Set present
    facts.set_fact_status("routes", FactStatus.PRESENT, location="routes/api.php", details="25 routes")
    assert facts.get_fact_status("routes") == FactStatus.PRESENT
    ev = facts.fact_evidence["routes"]
    assert ev.status == FactStatus.PRESENT
    assert ev.location == "routes/api.php"
    assert ev.details == "25 routes"

    # Set parser error
    facts.set_fact_status(
        "routes",
        FactStatus.PARSER_ERROR,
        location="routes/web.php",
        details="Syntax error on line 42",
        parser_error="ParseError: syntax error, unexpected token",
    )
    assert facts.get_fact_status("routes") == FactStatus.PARSER_ERROR
    assert "ParseError: syntax error, unexpected token" in facts.parse_errors


def test_rule_declares_evidence_needed():
    """Q4.6: Rule declares required_facts and evidence_needed."""
    rule = DummyRouteRule()
    assert "routes" in rule.required_facts
    assert "routes" in rule.evidence_needed


def test_rule_abstains_on_unknown_fact():
    """Q4.7: Rule abstains when required evidence is UNKNOWN."""
    facts = Facts(project_path=".")
    # "routes" is UNKNOWN by default
    assert facts.get_fact_status("routes") == FactStatus.UNKNOWN

    rule = DummyRouteRule()
    result = rule.run(facts, project_type="laravel")

    assert result.skipped is True
    assert result.abstained is True
    assert "Abstained: Required evidence 'routes' is unknown" in result.abstention_reason
    assert len(result.findings) == 0


def test_rule_abstains_on_parser_error():
    """Q4.7: Rule abstains when required evidence encountered a PARSER_ERROR."""
    facts = Facts(project_path=".")
    facts.set_fact_status(
        "routes",
        FactStatus.PARSER_ERROR,
        location="routes/api.php",
        parser_error="Fatal syntax error",
    )

    rule = DummyRouteRule()
    result = rule.run(facts, project_type="laravel")

    assert result.skipped is True
    assert result.abstained is True
    assert "parser_error" in result.abstention_reason
    assert "Fatal syntax error" in result.abstention_reason
    # Parser error does not fabricate findings
    assert len(result.findings) == 0


def test_rule_emits_when_fact_present_with_diagnostics():
    """Q4.8: Rule runs normally and produces findings with why_flagged and evidence_signals when fact is PRESENT."""
    from schemas.facts import RouteInfo

    facts = Facts(project_path=".")
    facts.set_fact_status("routes", FactStatus.PRESENT, location="routes/api.php")
    facts.routes.append(
        RouteInfo(
            method="GET",
            uri="/admin/dashboard",
            file_path="routes/api.php",
            line_number=10,
            middleware=[],
        )
    )

    rule = DummyRouteRule()
    result = rule.run(facts, project_type="laravel")

    assert result.skipped is False
    assert result.abstained is False
    assert len(result.findings) == 1

    finding = result.findings[0]
    assert finding.rule_id == "test-dummy-route-audit"
    assert "Emitted by rule 'test-dummy-route-audit'" in finding.why_flagged
    assert "Route: /admin/dashboard" in finding.evidence_signals
    assert "Missing middleware: auth" in finding.evidence_signals


def test_engine_deduplicates_ast_rule_with_regex_alias(tmp_path):
    """Q4.9-Q4.12: AST rule overriding analyze_ast and analyze_regex is not run twice."""
    tsx_file = tmp_path / "Button.tsx"
    tsx_file.write_text("<button>Click</button>", encoding="utf-8")

    facts = Facts(
        project_path=str(tmp_path),
        files=["Button.tsx"],
    )

    rule = DummyAstRuleWithRegexAlias()
    ruleset = Ruleset()
    engine = RuleEngine(ruleset=ruleset)
    engine.rules = [rule]

    result = engine.run(facts, project_type="react")

    # The finding must only be emitted ONCE, not duplicated
    matching_findings = [f for f in result.findings if f.rule_id == "test-dummy-ast-rule"]
    assert len(matching_findings) == 1
    assert result.rules_run == 1


def test_engine_tracks_abstained_count():
    """Test that EngineResult accurately counts rules that abstained."""
    facts = Facts(project_path=".")
    rule = DummyRouteRule()
    ruleset = Ruleset()
    engine = RuleEngine(ruleset=ruleset)
    engine.rules = [rule]

    result = engine.run(facts, project_type="laravel")
    assert result.rules_abstained == 1
    assert result.rules_skipped == 1
    assert result.rules_run == 0
    assert len(result.findings) == 0

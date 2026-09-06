"""
Test Coverage Ratio Rule

Flags projects where the number of test files is disproportionately low compared
to the number of source classes (models, controllers, services).

This is an AST-level quality gate — it uses Facts data, not file parsing.
Threshold is configurable via ruleset (default 0.3 = 30% test-to-source ratio).
"""

from __future__ import annotations

import re
from pathlib import Path

from core.source_store import read_text_cached
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class TestCoverageRatioRule(Rule):
    id = "test-coverage-ratio"
    name = "Test Coverage Evidence"
    description = "Uses a coverage report when available and otherwise emits only a low-confidence test-density signal"
    category = Category.MAINTAINABILITY
    default_severity = Severity.LOW
    type = "ast"
    severity_weight = 5
    confidence = "low"
    fix_suggestion = (
        "Add focused tests around core domain logic, critical user workflows, "
        "and security-sensitive code paths:\n"
        "1. Unit tests for services, DTOs, and domain logic\n"
        "2. Feature/integration tests for controller actions\n"
        "3. Security tests for authorization, tenant isolation, and input validation\n"
        "4. Policy matrix tests covering role-based access scenarios"
    )
    examples = {}
    priority = 2
    group = "Testing"
    applies_to = ["php-class"]
    references = []
    related_rules = ["tests-missing"]
    false_positive_notes = (
        "Projects using Pest or PHPUnit with test files outside standard `tests/` "
        "directories, or with a single test file that covers many source classes, "
        "may be flagged. Without a coverage report this is explicitly test density, not measured code coverage."
    )
    detection_type = "process"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "php", "type": "quality", "concern": "test-coverage"}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        root = Path(str(getattr(facts, "project_path", "") or "."))
        report = self._coverage_report(root)
        min_coverage = float(self.get_threshold("min_coverage_pct", 60) or 60)
        if report is not None:
            report_path, coverage = report
            if coverage >= min_coverage:
                return []
            return [
                self.create_finding(
                    title="Measured test coverage is below the configured target",
                    context=f"coverage={coverage:.1f}%",
                    file=report_path,
                    line_start=1,
                    description=f"The repository coverage report records {coverage:.1f}% coverage; the configured target is {min_coverage:.1f}%.",
                    why_it_matters="This finding is backed by executed coverage data rather than repository layout.",
                    suggested_fix=self.fix_suggestion,
                    confidence=0.96,
                    tags=["quality_gate", "testing", "coverage"],
                    evidence_signals=[f"coverage_report={report_path}", f"measured_coverage={coverage:.1f}", f"min_coverage={min_coverage:.1f}"],
                ),
            ]

        test_files_count = int(getattr(facts, "test_files_count", 0) or 0)
        source_count = len(getattr(facts, "models", []) or []) + len(getattr(facts, "controllers", []) or []) + len(getattr(facts, "services", []) or [])

        if source_count < int(self.get_threshold("min_source_classes", 20) or 20):
            return []

        min_ratio = float(self.get_threshold("min_test_ratio", 0.3) or 0.3)
        actual_ratio = test_files_count / source_count if source_count > 0 else 0

        if actual_ratio >= min_ratio:
            return []

        anchor = None
        for candidate in ["phpunit.xml", "phpunit.xml.dist", "pest.php", "composer.json", "artisan"]:
            if (root / candidate).exists():
                anchor = candidate
                break
        if not anchor:
            anchor = "project"

        return [
            self.create_finding(
                title="Repository has low test-file density",
                context=f"{test_files_count} tests / {source_count} source classes = {actual_ratio:.0%}",
                file=str(anchor),
                line_start=1,
                description=(
                    f"Project has {test_files_count} test file(s) for {source_count} source "
                    f"classes (models, controllers, services), giving a test-file density "
                    f"of {actual_ratio:.0%}. The advisory threshold is {min_ratio:.0%}; this is not measured code coverage."
                ),
                why_it_matters=(
                    "Low test coverage increases the risk of regressions during refactoring, "
                    "makes security auditing harder, and slows down onboarding of new developers."
                ),
                suggested_fix=self.fix_suggestion,
                confidence=0.58,
                tags=["quality_gate", "testing", "test-density"],
                evidence_signals=[
                    f"test_file_count={test_files_count}",
                    f"source_class_count={source_count}",
                    f"test_ratio={actual_ratio:.2f}",
                    f"min_ratio={min_ratio}",
                ],
            ),
        ]

    @staticmethod
    def _coverage_report(root: Path) -> tuple[str, float] | None:
        candidates = ["coverage.xml", "clover.xml", "build/logs/clover.xml", "coverage/clover.xml"]
        for relative in candidates:
            path = root / relative
            if not path.is_file():
                continue
            text = read_text_cached(path)
            if not text:
                continue
            line_rate = re.search(r'line-rate=["\'](?P<rate>0(?:\.\d+)?|1(?:\.0+)?)["\']', text, re.IGNORECASE)
            if line_rate:
                return relative, float(line_rate.group("rate")) * 100
            metrics = re.search(r'<metrics\b[^>]*statements=["\'](?P<total>\d+)["\'][^>]*coveredstatements=["\'](?P<covered>\d+)["\']', text, re.IGNORECASE)
            if metrics and int(metrics.group("total")) > 0:
                return relative, int(metrics.group("covered")) / int(metrics.group("total")) * 100
        return None

"""Manual date parsing in view rule.

Detects manual Carbon parsing in Blade templates where date formatting
on already-cast Carbon model instances is preferred.
"""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class ManualDateParsingInViewRule(Rule):
    id = "manual-date-parsing-in-view"
    name = "Manual Date Parsing in View"
    description = "Detects manual Carbon parsing inside Blade views instead of using casted model dates"
    category = Category.MAINTAINABILITY
    default_severity = Severity.LOW
    type = "regex"
    regex_file_extensions = [".blade.php"]
    severity_weight = 1
    confidence = "medium"
    fix_suggestion = "If this is an Eloquent attribute, declare it as 'datetime' in model casts. In Blade, call $model->date->format(...) directly."
    examples = {
        "bad": "{{ Carbon\\Carbon::parse($appointment->scheduled_at)->format('H:i') }}",
        "good": "{{ $appointment->scheduled_at->format('H:i') }}",
    }
    priority = 4
    group = "Laravel"
    applies_to = ["blade"]
    references = ["https://laravel.com/docs/eloquent-mutators#attribute-casting"]
    related_rules = []
    false_positive_notes = "Only flags Blade views parsing variables or properties with Carbon::parse/createFromFormat."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "quality", "concern": "blade-dates"}

    _MANUAL_VIEW_PARSE = re.compile(
        r"(?:Carbon(?:\\Carbon)?|Date)::(?:parse|createFromFormat)\s*\([^;]*?\$([A-Za-z_]\w*(?:->[A-Za-z_]\w*)?)",
        re.IGNORECASE,
    )

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if not file_path.endswith(".blade.php"):
            return []

        findings: list[Finding] = []
        for m in self._MANUAL_VIEW_PARSE.finditer(content):
            target = m.group(1)
            line = content.count("\n", 0, m.start()) + 1
            findings.append(
                self.create_finding(
                    title="Manual date parsing in Blade view",
                    file=file_path,
                    line_start=line,
                    description=(
                        f"Manual Carbon date parsing of `${target}` found in Blade view. "
                        "If this represents an Eloquent attribute, prefer declaring a datetime cast."
                    ),
                    why_it_matters=(
                        "Parsing date strings inside views couples the template to parsing format assumptions "
                        "and duplicates logic across views."
                    ),
                    suggested_fix=self.fix_suggestion,
                    context=f"{file_path}:{line}",
                    confidence=0.50,
                    severity=Severity.LOW,
                    tags=["laravel", "blade", "dates", "advisory"],
                )
            )
        return findings

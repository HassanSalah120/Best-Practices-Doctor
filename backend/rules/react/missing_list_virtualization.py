"""Evidence-based large list virtualization review."""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class MissingListVirtualizationRule(Rule):
    id = "missing-list-virtualization"
    name = "Large Rendered List Without Windowing"
    description = "Detects list rendering only when the file contains an explicit large collection bound"
    category = Category.PERFORMANCE
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    regex_file_extensions = [".jsx", ".tsx"]
    severity_weight = 3
    confidence = "medium"
    fix_suggestion = "Measure the rendered DOM first. If this list commonly renders over 100 complex rows, paginate or window it with react-window or @tanstack/virtual."
    examples = {"bad": "const rows = Array.from({ length: 500 }); rows.map(...) ", "good": "useVirtualizer({ count: rows.length })"}
    priority = 3
    group = "React Performance"
    applies_to = ["react-component", "page"]
    references = []
    related_rules = ["missing-pagination"]
    false_positive_notes = "No finding is emitted from collection names alone; an explicit 100+ item bound and a scroll/list rendering context are required."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "react", "type": "performance", "concern": "lists"}

    _MAP = re.compile(r"\b(?P<name>[A-Za-z_$][\w$]*)\.map\s*\(")
    _VIRTUAL = re.compile(r"react-window|@tanstack/(?:react-)?virtual|useVirtualizer|Virtual(?:ized)?List", re.IGNORECASE)
    _SCROLL_CONTEXT = re.compile(r"overflow-y-(?:auto|scroll)|overflow\s*:\s*(?:auto|scroll)|max-h-|height\s*:", re.IGNORECASE)

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if self._VIRTUAL.search(content) or not self._SCROLL_CONTEXT.search(content):
            return []
        threshold = int(self.get_threshold("min_explicit_items", 100) or 100)
        findings: list[Finding] = []
        for match in self._MAP.finditer(content):
            name = match.group("name")
            bound = self._explicit_bound(content, name)
            if bound < threshold:
                continue
            line = content.count("\n", 0, match.start()) + 1
            findings.append(self.create_finding(
                title="Explicitly large list is rendered without windowing",
                file=file_path,
                line_start=line,
                context=f"{file_path}:{line}:{name}",
                description=f"`{name}` has an explicit bound of at least {bound} items and is rendered with `.map()` in a scrollable context.",
                why_it_matters="This concrete item bound can create a large DOM; actual row complexity and runtime measurements should determine whether windowing is worthwhile.",
                suggested_fix=self.fix_suggestion,
                confidence=0.82,
                tags=["react", "performance", "lists"],
                evidence_signals=[f"collection={name}", f"explicit_item_bound={bound}", "scroll_context=true", "virtualization=false"],
            ))
        return findings[:1]

    @staticmethod
    def _explicit_bound(content: str, name: str) -> int:
        escaped = re.escape(name)
        patterns = [
            rf"\b(?:const|let|var)\s+{escaped}\s*=\s*(?:Array\.from\s*\(\s*\{{\s*length\s*:\s*|new\s+Array\s*\()(?P<n>\d+)",
            rf"\b{escaped}\s*=.*?\.slice\s*\(\s*0\s*,\s*(?P<n>\d+)\s*\)",
            rf"\b(?:pageSize|perPage|limit|maxItems)\s*[:=]\s*(?P<n>\d+)[\s\S]{{0,300}}\b{escaped}\.map\s*\(",
        ]
        values: list[int] = []
        for pattern in patterns:
            values.extend(int(match.group("n")) for match in re.finditer(pattern, content, re.IGNORECASE))
        return max(values, default=0)

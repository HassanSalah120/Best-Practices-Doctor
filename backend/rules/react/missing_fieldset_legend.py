"""Missing fieldset legend rule."""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class MissingFieldsetLegendRule(Rule):
    id = "missing-fieldset-legend"
    name = "Missing Fieldset Legend"
    description = "Detects radio/checkbox groups without fieldset and legend"
    category = Category.ACCESSIBILITY
    default_severity = Severity.HIGH
    type = "regex"
    regex_file_extensions = [".jsx", ".tsx"]
    severity_weight = 8
    confidence = "medium"
    fix_suggestion = "Wrap related radio/checkbox groups in <fieldset> with a <legend> describing the group. Screen readers announce the legend when entering the group."
    examples = {"bad": "<div><input type=\"radio\" name=\"size\" value=\"s\"/><input type=\"radio\" name=\"size\" value=\"l\"/></div>", "good": "<fieldset><legend>Size</legend><input type=\"radio\" name=\"size\" value=\"s\"/></fieldset>"}
    priority = 2
    group = "React Accessibility"
    applies_to = ["form", "react-component"]
    references = ["WCAG 1.3.1 Info and Relationships"]
    related_rules = []
    false_positive_notes = "Single radio/checkbox controls are skipped; the rule targets groups."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "react", "type": "accessibility", "concern": "forms"}
    _INPUT = re.compile(r"<input\b[^>]*type=['\"](?P<type>radio|checkbox)['\"][^>]*>", re.IGNORECASE)
    _NAME_ATTR = re.compile(r"\bname=['\"](?P<name>[^'\"]+)['\"]", re.IGNORECASE)

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        content_low = content.lower()
        if '<fieldset' in content_low and '<legend' in content_low:
            return []
        if 'role="radiogroup"' in content_low or "role='radiogroup'" in content_low or 'role="group"' in content_low or "role='group'" in content_low:
            return []

        matches = list(self._INPUT.finditer(content))
        if len(matches) < 2:
            return []

        # Filter out inputs inside table headers or table data cells, or table selection checkboxes with explicit aria-label
        non_table_matches = []
        for m in matches:
            tag_text = m.group(0)
            if "aria-label=" in tag_text and any(term in tag_text.lower() for term in ("select", "bulk", "choose", "toggle")):
                continue
            prefix = content[max(0, m.start() - 120):m.start()].lower()
            if "<td" in prefix or "<th" in prefix:
                continue
            non_table_matches.append(m)

        if len(non_table_matches) < 2:
            return []

        # Check if there is a radio button among matches
        has_radio = any("radio" in m.group(0).lower() for m in non_table_matches)
        if has_radio:
            line = content.count('\n', 0, non_table_matches[0].start()) + 1
            return [self.create_finding(
                "Radio/checkbox group lacks fieldset and legend",
                file_path,
                line,
                "Multiple related choice controls are present without a fieldset/legend wrapper.",
                "Screen readers announce legends to provide group context for related inputs.",
                self.fix_suggestion,
                context=f"{file_path}:{line}",
                confidence=0.72,
                tags=["react", "accessibility", "forms"],
            )]

        # If only checkboxes: only flag when checkboxes share the same name attribute (e.g. name="a" or name="interests[]")
        # Standalone boolean checkboxes with different names or independent state are NOT choice groups
        name_counts: dict[str, int] = {}
        first_group_match = None
        for m in non_table_matches:
            name_m = self._NAME_ATTR.search(m.group(0))
            if name_m:
                name = name_m.group("name")
                name_counts[name] = name_counts.get(name, 0) + 1
                if name_counts[name] >= 2 and first_group_match is None:
                    first_group_match = m

        if first_group_match is not None:
            line = content.count('\n', 0, first_group_match.start()) + 1
            return [self.create_finding(
                "Radio/checkbox group lacks fieldset and legend",
                file_path,
                line,
                "Multiple related choice controls are present without a fieldset/legend wrapper.",
                "Screen readers announce legends to provide group context for related inputs.",
                self.fix_suggestion,
                context=f"{file_path}:{line}",
                confidence=0.72,
                tags=["react", "accessibility", "forms"],
            )]

        return []

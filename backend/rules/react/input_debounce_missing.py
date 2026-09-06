"""Detect direct network requests from text-input change events."""
from __future__ import annotations

import re

from core.tailwind_analysis import iter_opening_tags
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class InputDebounceMissingRule(Rule):
    id = "input-debounce-missing"
    name = "Text Input Direct Network Request"
    description = "Detects text-input onChange handlers that directly issue a network request without rate control"
    category = Category.PERFORMANCE
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    regex_file_extensions = [".jsx", ".tsx"]
    severity_weight = 3
    confidence = "medium"
    fix_suggestion = "If requests occur on every keystroke, debounce or defer the query and cancel stale requests. Keep immediate local filtering unchanged."
    examples = {"bad": "onChange={e => fetch(`/search?q=${e.target.value}`)}", "good": "const query = useDeferredValue(value)"}
    priority = 3
    group = "React Performance"
    applies_to = ["react-component", "form"]
    references = []
    related_rules = []
    false_positive_notes = "Local search/filter functions are not treated as network requests. Named handlers and abstractions are left unreported unless their body is locally provable."
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "react", "type": "performance", "concern": "forms"}

    _NETWORK = re.compile(r"\b(?:fetch\s*\(|axios(?:\.[a-z]+)?\s*\(|(?:router|Inertia)\.(?:get|post|put|patch|delete|reload)\s*\(|mutateAsync\s*\()", re.IGNORECASE)
    _RATE_CONTROL = re.compile(r"deboun|throttl|useDeferredValue|startTransition|setTimeout|AbortController", re.IGNORECASE)

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for tag in iter_opening_tags(content, {"input"}):
            attrs = tag.attributes or ""
            if re.search(r"\btype\s*=\s*['\"](?:hidden|checkbox|radio|file|range|color)['\"]", attrs, re.IGNORECASE):
                continue
            change = re.search(r"\bonChange\s*=\s*\{(?P<body>[\s\S]*?)\}", attrs, re.IGNORECASE)
            if not change:
                continue
            body = change.group("body") or ""
            if not self._NETWORK.search(body) or self._RATE_CONTROL.search(body):
                continue
            line = tag.line
            findings.append(self.create_finding(
                title="Text input change directly issues a network request",
                file=file_path,
                line_start=line,
                context=f"{file_path}:{line}",
                description="A text-like input has an inline onChange handler containing a direct network-client call and no local rate-control signal.",
                why_it_matters="If invoked for every keystroke, this can create avoidable requests and stale-response races; local filtering is intentionally not flagged.",
                suggested_fix=self.fix_suggestion,
                confidence=0.88,
                tags=["react", "performance", "forms", "network"],
                evidence_signals=["text_input=true", "inline_onchange=true", "direct_network_call=true", "rate_control=false"],
            ))
        return findings[:1]

"""Review state-transition writes in projects that already use domain events."""
from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class MissingDomainEventRule(Rule):
    id = "missing-domain-event"
    name = "Domain Event Convention Gap"
    description = "Reviews significant state transitions only in projects with an established domain-event architecture"
    category = Category.ARCHITECTURE
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    type = "regex"
    severity_weight = 1
    confidence = "low"
    fix_suggestion = "Confirm whether this transition has external side effects. If the project convention requires it, dispatch an event after the transaction commits."
    examples = {}
    priority = 4
    group = "Architecture Integrity"
    applies_to = ["service", "controller"]
    references = []
    related_rules = []
    false_positive_notes = "No rule is emitted merely because a model is named Order, Payment, Invoice, or User. Established event adoption and a state-transition method name are required."
    detection_type = "regex"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "architecture", "concern": "domain-events"}

    _TRANSITION_METHOD = re.compile(r"\bfunction\s+(?P<method>(?:approve|reject|cancel|complete|activate|deactivate|pay|refund|register|publish|archive|restore)\w*)\s*\([^)]*\)\s*\{", re.IGNORECASE)
    _EVENT = re.compile(
        r"(?:\bevent\s*\(|\bEvent::dispatch\s*\(|::dispatch\s*\("
        r"|\bdispatchAfterResponse\b|\$dispatchesEvents\b|\bHasEvents\b)",
        re.IGNORECASE,
    )

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        return []

    def analyze_regex(self, file_path: str, content: str, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        norm = file_path.replace("\\", "/").lower()
        min_events = int(self.get_threshold("min_existing_domain_events", 3) or 3)
        if "/tests/" in f"/{norm}" or len(getattr(facts, "events", []) or []) < min_events:
            return []
        model_names = {str(model.name or "") for model in (getattr(facts, "models", []) or []) if str(model.name or "")}
        if not model_names:
            return []
        model_write = re.compile(rf"(?:\b(?:{'|'.join(re.escape(name) for name in sorted(model_names))})::(?:create|update|delete)\s*\(|\$[A-Za-z_]\w*->(?:save|update|delete)\s*\()")
        findings: list[Finding] = []
        for method in self._TRANSITION_METHOD.finditer(content):
            body, _end = self._balanced_body(content, method.end() - 1)
            if not body or not model_write.search(body) or self._EVENT.search(body):
                continue
            line = content.count("\n", 0, method.start()) + 1
            name = method.group("method")
            findings.append(self.create_finding(
                title="State transition may bypass the project's domain-event convention",
                file=file_path,
                line_start=line,
                context=f"{file_path}:{name}",
                description=f"`{name}` writes a known model without a local event signal in a project containing at least {min_events} event classes.",
                why_it_matters="If this transition drives notifications, projections, or integrations, bypassing the established event boundary can make behavior inconsistent.",
                suggested_fix=self.fix_suggestion,
                confidence=0.68,
                tags=["laravel", "architecture", "events"],
                evidence_signals=[f"transition_method={name}", f"existing_events={len(facts.events)}", "known_model_write=true", "local_event=false"],
            ))
        return findings[:1]

    @staticmethod
    def _balanced_body(text: str, opening: int) -> tuple[str, int]:
        depth = 0
        for index in range(opening, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    return text[opening + 1:index], index
        return "", opening

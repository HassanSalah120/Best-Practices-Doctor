from __future__ import annotations

import re
from pathlib import Path

from core.source_store import read_text_cached
from rules.base import Rule
from rules.devops._helpers import iter_project_files, rel_path
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class MissingModelObserverRegistrationRule(Rule):
    id = "missing-model-observer-registration"
    name = "Missing Model Observer Registration"
    description = "Detects Laravel Observer classes that are never registered in a ServiceProvider"
    category = Category.DATA_INTEGRITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"
    severity_weight = 8
    confidence = "medium"
    fix_suggestion = "Register the Observer in a ServiceProvider boot() method: Model::observe(ObserverClass::class). Unregistered Observers silently do nothing."
    examples = {
        "bad": "app/Observers/OrderObserver.php exists, but Order::observe(OrderObserver::class) is absent.",
        "good": "Order::observe(OrderObserver::class);",
    }
    priority = 2
    group = "Architecture Integrity"
    applies_to = ["observer", "provider"]
    references = ["Laravel Eloquent Observers"]
    related_rules = ["observer-heavy-logic"]
    false_positive_notes = "May be intentional if observers are registered dynamically by a package or test bootstrap."
    detection_type = "cross-file"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "architecture", "concern": "observer-registration"}

    _OBSERVER_METHODS = ("created", "updated", "deleted", "saving", "saved", "creating", "deleting")

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        project_sources = self._project_php_sources(facts)
        observers = self._observer_files(facts, project_sources)
        if not observers:
            return []
        registration_text = "\n".join(text for _, text in project_sources)
        findings: list[Finding] = []
        for path, class_name, line in observers:
            if self._is_registered(class_name, registration_text):
                continue
            rel = rel_path(facts, path)
            findings.append(
                self.create_finding(
                    title="Observer class is not registered",
                    file=rel,
                    line_start=line,
                    context=f"observer:{class_name}",
                    description=f"{class_name} defines observer methods, but no observer registration was found.",
                    why_it_matters="An unregistered Observer class never receives model lifecycle events, so its side effects silently do nothing.",
                    suggested_fix=self.fix_suggestion,
                    confidence=0.78,
                    tags=["laravel", "observer", "service-provider"],
                    evidence_signals=["observer_class_exists=true", "observer_registration_missing=true"],
                ),
            )
        return findings

    def _project_php_sources(self, facts: Facts) -> list[tuple[Path, str]]:
        out: list[tuple[Path, str]] = []
        for path in iter_project_files(facts, "*.php"):
            text = read_text_cached(path)
            if text:
                out.append((path, text))
        return out

    def _observer_files(
        self,
        facts: Facts,
        project_sources: list[tuple[Path, str]],
    ) -> list[tuple[Path, str, int]]:
        out: list[tuple[Path, str, int]] = []
        class_paths = {
            str(getattr(cls, "file_path", "") or "").replace("\\", "/").lower(): str(getattr(cls, "name", "") or "")
            for cls in (facts.classes or [])
        }
        root = Path(getattr(facts, "project_path", "") or ".")
        for path, text in project_sources:
            if not any(re.search(rf"\bfunction\s+{name}\s*\(", text) for name in self._OBSERVER_METHODS):
                continue
            match = re.search(r"\bclass\s+([A-Za-z0-9_]+)", text)
            if not match:
                continue
            class_name = match.group(1)
            try:
                relative = path.relative_to(root).as_posix().lower()
            except ValueError:
                relative = path.as_posix().lower()
            fact_name = class_paths.get(relative, "")
            if not class_name.lower().endswith("observer") and not fact_name.lower().endswith("observer"):
                continue
            out.append((path, class_name, text.count("\n", 0, match.start()) + 1))
        return out

    def _is_registered(self, class_name: str, project_text: str) -> bool:
        if not project_text:
            return False
        escaped = re.escape(class_name)
        return bool(
            re.search(rf"::observe\s*\(\s*(?:new\s+)?(?:\\?[A-Za-z_][A-Za-z0-9_]*\\)*{escaped}(?:::class)?\b", project_text)
            or re.search(rf"#\[[^\]]*\bObservedBy\s*\([^\]]*\b{escaped}::class\b", project_text, re.DOTALL)
            or re.search(rf"\$observers\s*=\s*\[[^;]*\b{escaped}::class\b", project_text, re.DOTALL),
        )

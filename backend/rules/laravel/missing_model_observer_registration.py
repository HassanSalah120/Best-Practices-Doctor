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
        observers = self._find_observer_candidates(facts)
        if not observers:
            return []
        registration_text = self._gather_registration_text(facts)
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

    def _find_observer_candidates(self, facts: Facts) -> list[tuple[Path, str, int]]:
        root = Path(getattr(facts, "project_path", "") or ".")
        candidates: list[tuple[Path, str, int]] = []
        seen_names: set[str] = set()

        # Check facts.classes / facts.observers
        candidate_classes = [
            cls for cls in (getattr(facts, "classes", []) or [])
            if str(cls.name or "").lower().endswith("observer") or "/observers/" in str(cls.file_path or "").replace("\\", "/").lower()
        ]
        for cls in candidate_classes:
            rel = str(cls.file_path or "")
            if not rel or cls.name in seen_names:
                continue
            path = root / rel
            text = read_text_cached(path)
            if not text:
                continue
            if not any(re.search(rf"\bfunction\s+{name}\s*\(", text) for name in self._OBSERVER_METHODS):
                continue
            seen_names.add(cls.name)
            candidates.append((path, cls.name, cls.line_start or 1))

        # Check for unindexed observer files if any
        if not candidates:
            for p in (getattr(facts, "files", []) or []):
                p_str = str(p or "").replace("\\", "/")
                if p_str.lower().endswith("observer.php"):
                    path = root / p_str
                    text = read_text_cached(path)
                    if not text:
                        continue
                    if not any(re.search(rf"\bfunction\s+{name}\s*\(", text) for name in self._OBSERVER_METHODS):
                        continue
                    match = re.search(r"\bclass\s+([A-Za-z0-9_]+)", text)
                    if match and match.group(1) not in seen_names:
                        seen_names.add(match.group(1))
                        candidates.append((path, match.group(1), text.count("\n", 0, match.start()) + 1))
        return candidates

    def _gather_registration_text(self, facts: Facts) -> str:
        root = Path(getattr(facts, "project_path", "") or ".")
        texts: list[str] = []
        for p in (getattr(facts, "files", []) or []):
            p_str = str(p or "").replace("\\", "/").lower()
            if not p_str.endswith(".php"):
                continue
            if any(part in p_str for part in ("/providers/", "/provider/", "/models/", "/model/", "bootstrap/")):
                text = read_text_cached(root / str(p))
                if text and any(token in text for token in ("::observe", "ObservedBy", "$observers")):
                    texts.append(text)
        return "\n".join(texts)

    def _is_registered(self, class_name: str, project_text: str) -> bool:
        if not project_text:
            return False
        escaped = re.escape(class_name)
        return bool(
            re.search(rf"::observe\s*\(\s*(?:new\s+)?(?:\\?[A-Za-z_][A-Za-z0-9_]*\\)*{escaped}(?:::class)?\b", project_text)
            or re.search(rf"#\[[^\]]*\bObservedBy\s*\([^\]]*\b{escaped}::class\b", project_text, re.DOTALL)
            or re.search(rf"\$observers\s*=\s*\[[^;]*\b{escaped}::class\b", project_text, re.DOTALL),
        )

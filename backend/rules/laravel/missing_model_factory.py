"""Missing model factory rule."""
from __future__ import annotations

from pathlib import Path

from core.source_store import read_text_cached
from rules.devops._helpers import iter_project_files
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class MissingModelFactoryRule(Rule):
    id = "missing-model-factory"
    name = "Missing Model Factory"
    description = "Detects Eloquent models without corresponding Factory classes"
    category = Category.DATA_INTEGRITY
    default_severity = Severity.MEDIUM
    type = "ast"
    severity_weight = 5
    confidence = "high"
    fix_suggestion = "Create a factory for every model using php artisan make:factory. Factories are essential for clean test setup."
    examples = {"bad": "class Product extends Model { } // no ProductFactory.php", "good": "class ProductFactory extends Factory { public function definition(): array { ... } }"}
    priority = 3
    group = "Testing"
    applies_to = ["model"]
    references = []
    related_rules = ["tests-missing", "low-coverage-files"]
    false_positive_notes = "Pivot models and abstract base models are skipped because they often do not need factories."
    detection_type = "cross-file"
    analysis_cost = "high"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "testing", "concern": "factories"}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        files = {self._normalize_path(p) for p in facts.files}
        factory_names = {
            path.name.lower()
            for path in iter_project_files(facts, "*Factory.php")
        }
        require_factory_intent = bool(self.get_threshold("require_factory_intent", False))
        findings: list[Finding] = []
        for model in facts.models:
            if model.is_abstract or (model.extends or "").endswith("Pivot") or model.name.endswith("Pivot"):
                continue
            if require_factory_intent and not any(str(trait or "").split("\\")[-1] == "HasFactory" for trait in (model.traits or [])):
                continue
            expected = f"database/factories/{model.name}Factory.php"
            if (
                expected in files
                or f"{model.name}Factory.php".lower() in factory_names
                or self._has_custom_factory_mapping(facts, model.file_path)
            ):
                continue
            findings.append(self.create_finding("Eloquent model is missing a factory", model.file_path, model.line_start or 1, f"Model `{model.name}` declares factory support, but no matching or custom factory mapping was found.", "Factories keep tests expressive and prevent brittle hand-built model fixtures.", self.fix_suggestion, context=model.fqcn or model.name, confidence=0.9, tags=["laravel", "testing", "factory"], evidence_signals=["factory_intent=true", "factory_implementation_missing=true"]))
        return findings

    @staticmethod
    def _normalize_path(path: str) -> str:
        normalized = str(path or "").replace("\\", "/")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        return normalized

    @staticmethod
    def _has_custom_factory_mapping(facts: Facts, model_file: str) -> bool:
        root = Path(str(getattr(facts, "project_path", "") or "."))
        path = Path(str(model_file or ""))
        if not path.is_absolute():
            path = root / path
        text = read_text_cached(path)
        return "function newFactory(" in text or "#[UseFactory(" in text or "#[\\UseFactory(" in text

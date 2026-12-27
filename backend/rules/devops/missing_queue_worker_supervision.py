from __future__ import annotations

import json
import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics

from ._helpers import (
    is_laravel_project,
    iter_project_files,
    production_config_files,
    production_deployment_signals,
    project_file_exists,
    read_project_file,
    read_path,
    rel_path,
)


class MissingQueueWorkerSupervisionRule(Rule):
    id = "missing-queue-worker-supervision"
    name = "Missing Queue Worker Supervision"
    description = "Detects Laravel queue usage without Horizon or supervisor worker restart configuration"
    category = Category.OPERATIONS
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.RISK
    type = "ast"
    severity_weight = 8
    confidence = "medium"
    fix_suggestion = "Install Laravel Horizon for queue monitoring or add a Supervisord config that restarts queue workers automatically on failure."
    examples = {"bad": "app/Jobs/SendEmail.php exists but no Horizon or supervisor config", "good": "laravel/horizon is installed"}
    priority = 2
    group = "DevOps"
    applies_to = ["global"]
    references = []
    related_rules = ["job-missing-retry-policy", "queue-job-missing-failure-handling"]
    false_positive_notes = "Managed platforms may supervise queue workers outside the repository. Document that external process supervision if intentional."
    detection_type = "cross-file"
    analysis_cost = "medium"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "performance", "concern": "queue-supervision"}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if not is_laravel_project(facts):
            return []
        if not self._uses_queues(facts):
            return []
        supervision = self._supervision_signals(facts)
        if supervision:
            return []
        deployment = production_deployment_signals(facts)
        if not deployment:
            return []
        return [
            self.create_finding(
                title="Deployed queue workers lack repository-visible supervision",
                file="",
                line_start=1,
                context="project:queue-supervision",
                description="Queue usage and production deployment configuration were detected, but no repository-visible worker process manager or managed-platform worker declaration was found.",
                why_it_matters="If supervision is not provided externally, crashed workers can stop processing jobs silently.",
                suggested_fix=self.fix_suggestion,
                confidence=0.68,
                tags=["devops", "queues", "supervision"],
                evidence_signals=["queue_usage_detected=true", "queue_supervision_detected=false", *sorted(deployment)],
            ),
        ]

    def _uses_queues(self, facts: Facts) -> bool:
        composer = read_project_file(facts, "composer.json").lower()
        if any(token in composer for token in ("laravel/horizon", "laravel/queue", "enqueue/")):
            return True
        if getattr(facts, "jobs", None):
            return True
        for cls in getattr(facts, "classes", []) or []:
            implements = [str(i or "").lower() for i in getattr(cls, "implements", []) or []]
            if any("shouldqueue" in imp for imp in implements):
                return True
        for path in iter_project_files(facts, "*.php"):
            try:
                content = read_path(path)
                if "ShouldQueue" in content or (
                    "dispatch" in content.lower()
                    and re.search(
                        r"\b(?:[A-Z][A-Za-z0-9_]*Job::dispatch|dispatch\s*\(\s*new\s+[A-Z][A-Za-z0-9_]*Job\b)",
                        content,
                    )
                ):
                    return True
            except Exception:
                continue
        return False

    def _supervision_signals(self, facts: Facts) -> set[str]:
        signals: set[str] = set()
        composer_text = read_project_file(facts, "composer.json")
        try:
            composer = json.loads(composer_text or "{}")
        except Exception:
            composer = {}
        packages = {}
        if isinstance(composer, dict):
            packages.update(composer.get("require", {}) or {})
            packages.update(composer.get("require-dev", {}) or {})
        if "laravel/horizon" in {str(k).lower() for k in packages}:
            signals.add("laravel_horizon_package=true")
        if project_file_exists(facts, "config/horizon.php"):
            signals.add("horizon_config=true")
        platform_files = ["Procfile", "render.yaml", "railway.json", "fly.toml", "docker-compose.yml", "docker-compose.yaml"]
        for relative in platform_files:
            text = read_project_file(facts, relative).lower()
            if "queue:work" in text or "horizon" in text or ("worker" in text and "artisan" in text):
                signals.add(f"platform_worker={relative}")
        for path in production_config_files(facts):
            text = read_path(path).lower()
            if "queue:work" in text or "artisan horizon" in text or ("worker" in text and "artisan" in text):
                signals.add(f"deployment_worker={rel_path(facts, path)}")
        # Use the shared, pruned inventory so custom deployment directories are
        # supported without repeatedly traversing vendor/build trees.
        for path in iter_project_files(facts, "*.conf"):
            text = read_path(path).lower()
            if "[program:" in text and "php artisan queue:work" in text:
                signals.add(f"supervisor_config={path.name}")
        return signals

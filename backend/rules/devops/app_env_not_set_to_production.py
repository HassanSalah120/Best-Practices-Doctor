from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics

from ._helpers import (
    env_value,
    is_laravel_project,
    production_config_files,
    read_path,
    read_project_file,
    rel_path,
)


class AppEnvNotSetToProductionRule(Rule):
    id = "app-env-not-set-to-production"
    name = "App Env Not Set To Production"
    description = "Detects environment defaults that encourage production servers to run in local/development mode"
    category = Category.OPERATIONS
    default_severity = Severity.MEDIUM
    default_classification = FindingClassification.RISK
    type = "ast"
    severity_weight = 5
    confidence = "medium"
    fix_suggestion = "Keep development defaults in .env.example, but set APP_ENV=production in the actual production runtime or deployment manifest."
    examples = {"bad": ".env.production: APP_ENV=local", "good": ".env.production: APP_ENV=production"}
    priority = 2
    group = "DevOps"
    applies_to = ["global"]
    references = ["OWASP A05:2021 - Security Misconfiguration"]
    related_rules = ["app-debug-not-false-in-production"]
    false_positive_notes = "Will fire on development-only repos where production deployment is not the goal. Suppress with evidence if intentional."
    detection_type = "cross-file"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "security", "concern": "app-env-default"}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if not is_laravel_project(facts):
            return []
        findings: list[Finding] = []
        app_config = read_project_file(facts, "config/app.php")
        match = re.search(r"""['\""]env['\""]\s*=>\s*['\""](?:local|development)['\""]""", app_config, re.IGNORECASE)
        if match:
            findings.append(
                self.create_finding(
                    title="config/app.php hardcodes local environment",
                    file="config/app.php",
                    line_start=app_config.count("\n", 0, match.start()) + 1,
                    context="config/app.php:env",
                    description="The Laravel env config is hardcoded to local.",
                    why_it_matters="Hardcoded local environment defaults can disable production-safe behavior.",
                    suggested_fix="Read APP_ENV from the runtime environment instead of hardcoding it in config/app.php.",
                    confidence=0.94,
                    tags=["devops", "env", "laravel"],
                    evidence_signals=["config_env_literal_local=true"],
                ),
            )
        for path in production_config_files(facts):
            text = read_path(path)
            value = env_value(text, "APP_ENV")
            if value not in {"local", "development", "testing"}:
                continue
            relative = rel_path(facts, path)
            findings.append(
                self.create_finding(
                    title="Production deployment config selects a development environment",
                    file=relative,
                    line_start=text.count("\n", 0, re.search(r"APP_ENV\s*=", text, re.IGNORECASE).start()) + 1,
                    context=f"{relative}:APP_ENV",
                    description=f"A production/deployment-specific file sets APP_ENV={value}.",
                    why_it_matters="This is direct repository evidence that a deployed runtime may use development behavior.",
                    suggested_fix=self.fix_suggestion,
                    confidence=0.93,
                    tags=["devops", "env", "laravel", "production"],
                    evidence_signals=[f"production_config={relative}", f"app_env={value}"],
                ),
            )
        return findings

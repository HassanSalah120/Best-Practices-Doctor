from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics

from ._helpers import env_value, is_laravel_project, production_config_files, read_path, read_project_file, rel_path


class AppDebugNotFalseInProductionRule(Rule):
    id = "app-debug-not-false-in-production"
    name = "App Debug Not False In Production"
    description = "Detects debug defaults that enable Laravel debug mode in production-facing configuration"
    category = Category.OPERATIONS
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"
    severity_weight = 8
    confidence = "high"
    fix_suggestion = "Set 'debug' => env('APP_DEBUG', false) and ensure the actual production runtime sets APP_DEBUG=false."
    examples = {"bad": "'debug' => true", "good": "'debug' => env('APP_DEBUG', false)"}
    priority = 1
    group = "DevOps"
    applies_to = ["global"]
    references = ["OWASP A05:2021 - Security Misconfiguration"]
    related_rules = ["debug-exposure-risk"]
    false_positive_notes = "Development-only repositories may intentionally default debug mode on; production apps should not."
    detection_type = "cross-file"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "security", "concern": "debug-default"}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        if not is_laravel_project(facts):
            return []
        findings: list[Finding] = []
        app_config = read_project_file(facts, "config/app.php")
        match = re.search(r"""['\""]debug['\""]\s*=>\s*true\b""", app_config, re.IGNORECASE)
        if match:
            findings.append(
                self.create_finding(
                    title="config/app.php enables debug literally",
                    file="config/app.php",
                    line_start=app_config.count("\n", 0, match.start()) + 1,
                    context="config/app.php:debug",
                    description="The Laravel debug config is set to literal true instead of a safe env default.",
                    why_it_matters="Debug mode can expose stack traces, secrets, SQL, and application internals to users.",
                    suggested_fix=self.fix_suggestion,
                    confidence=0.96,
                    tags=["devops", "debug", "laravel"],
                    evidence_signals=["config_debug_literal_true=true"],
                ),
            )

        for path in production_config_files(facts):
            text = read_path(path)
            if env_value(text, "APP_DEBUG") != "true":
                continue
            relative = rel_path(facts, path)
            match = re.search(r"APP_DEBUG\s*=", text, re.IGNORECASE)
            findings.append(
                self.create_finding(
                    title="Production deployment config enables debug mode",
                    file=relative,
                    line_start=text.count("\n", 0, match.start()) + 1 if match else 1,
                    context=f"{relative}:APP_DEBUG",
                    description="A production/deployment-specific file sets APP_DEBUG=true.",
                    why_it_matters="This is direct repository evidence that stack traces and application internals may be exposed in production.",
                    suggested_fix=self.fix_suggestion,
                    confidence=0.97,
                    tags=["devops", "debug", "env", "production"],
                    evidence_signals=[f"production_config={relative}", "app_debug=true"],
                ),
            )
        return findings

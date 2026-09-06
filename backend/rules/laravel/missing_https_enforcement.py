"""Detect direct evidence of an insecure production application URL.

HTTPS enforcement is commonly owned by a proxy, CDN, or load balancer, so the
absence of ``URL::forceScheme`` is not itself a finding.
"""
from __future__ import annotations

import re

from rules.base import Rule
from rules.devops._helpers import env_value, production_config_files, read_path, rel_path
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class MissingHttpsEnforcementRule(Rule):
    id = "missing-https-enforcement"
    name = "Insecure Production Application URL"
    description = "Detects production-specific repository configuration that explicitly uses an HTTP public application URL"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"
    severity_weight = 7
    confidence = "high"
    fix_suggestion = "Set the production public URL to https:// and enforce HTTP-to-HTTPS redirection at the infrastructure boundary that terminates TLS."
    examples = {"bad": ".env.production: APP_URL=http://example.com", "good": ".env.production: APP_URL=https://example.com"}
    priority = 1
    group = "Security Hardening"
    applies_to = ["global"]
    references = ["OWASP A05:2021 - Security Misconfiguration"]
    related_rules = ["insecure-session-cookie-config"]
    false_positive_notes = "No absence finding is emitted. Localhost/private development URLs and .env.example are excluded."
    detection_type = "cross-file"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "security", "concern": "https-enforcement"}

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        findings: list[Finding] = []
        for path in production_config_files(facts):
            text = read_path(path)
            value = env_value(text, "APP_URL")
            if not value or not value.startswith("http://"):
                continue
            if re.search(r"http://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|[\w.-]+\.internal)(?::|/|$)", value, re.IGNORECASE):
                continue
            relative = rel_path(facts, path)
            match = re.search(r"APP_URL\s*=", text, re.IGNORECASE)
            findings.append(self.create_finding(
                title="Production configuration uses an HTTP public application URL",
                context=f"{relative}:APP_URL",
                file=relative,
                line_start=text.count("\n", 0, match.start()) + 1 if match else 1,
                description=f"A production/deployment-specific file sets APP_URL to `{value}`.",
                why_it_matters="This is direct evidence of an insecure public URL; unlike application-level forceScheme absence, it is not explained by where TLS termination is implemented.",
                suggested_fix=self.fix_suggestion,
                confidence=0.96,
                tags=["security", "https", "deployment"],
                evidence_signals=[f"production_config={relative}", "public_app_url_scheme=http"],
            ))
        return findings

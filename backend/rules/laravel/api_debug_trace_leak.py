"""
API Debug Trace Leak detector.
"""

from __future__ import annotations

import re

from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class ApiDebugTraceLeakRule(Rule):
    id = "api-debug-trace-leak"
    name = "API Debug Trace Leak"
    description = "Detects production debug defaults that can leak stack traces or internals"
    category = Category.OBSERVABILITY
    default_severity = Severity.HIGH
    type = "regex"
    regex_file_extensions = [".env", ".env.example", ".php"]

    _ALLOWLIST = ("/tests/", "/test/", "/vendor/")
    _DEBUG_TRUE = re.compile(r"APP_DEBUG\s*=\s*(true|1)\b", re.IGNORECASE)
    _DEBUG_DEFAULT_TRUE = re.compile(
        r"['\"]debug['\"]\s*=>\s*env\s*\(\s*['\"]APP_DEBUG['\"]\s*,\s*true\s*\)",
        re.IGNORECASE,
    )
    _DEBUG_EXPLICIT_FALSE = re.compile(r"APP_DEBUG\s*=\s*false\b", re.IGNORECASE)
    _PRODUCTION_ENV = re.compile(r"APP_ENV\s*=\s*['\"]?production['\"]?\b", re.IGNORECASE)
    severity_weight = 0
    confidence = 'medium'
    fix_suggestion = 'Remove the api debug trace leak risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Security Hardening'
    applies_to = ['global']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = ''
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'api-debug-trace'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        return []

    def analyze_regex(
        self,
        file_path: str,
        content: str,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        norm = (file_path or "").replace("\\", "/").lower()
        if any(marker in norm for marker in self._ALLOWLIST):
            return []
        is_env = norm.endswith(".env") or "/.env." in f"/{norm}" or norm.startswith(".env.")
        is_example = norm.endswith((".env.example", ".env.sample", ".env.template"))
        is_production_env = (
            any(token in norm for token in (".env.production", ".env.prod", "production.env"))
            or bool(self._PRODUCTION_ENV.search(content or ""))
        )
        has_unsafe_php_default = bool(self._DEBUG_DEFAULT_TRUE.search(content or ""))
        if not is_env and not has_unsafe_php_default:
            return []

        findings: list[Finding] = []
        lines = content.splitlines()

        for i, line in enumerate(lines, start=1):
            if self._DEBUG_TRUE.search(line):
                # Example/local environment files commonly enable debug for
                # developer ergonomics. That is not production exposure.
                if is_example or not is_production_env:
                    continue
                findings.append(
                    self.create_finding(
                        title="APP_DEBUG appears enabled in production-facing config",
                        context=line.strip()[:80],
                        file=file_path,
                        line_start=i,
                        description=(
                            "Detected `APP_DEBUG=true` style configuration, which can expose stack traces and internal details."
                        ),
                        why_it_matters=(
                            "Verbose framework traces can leak secrets, SQL, file paths, and implementation details to attackers."
                        ),
                        suggested_fix=(
                            "Set `APP_DEBUG=false` for production and keep it enabled only in local development environments."
                        ),
                        confidence=0.92,
                        tags=["laravel", "security", "debug", "trace-leak"],
                        evidence_signals=["app_debug_enabled=true"],
                    ),
                )
            elif self._DEBUG_DEFAULT_TRUE.search(line):
                findings.append(
                    self.create_finding(
                        title="Debug config defaults to true",
                        context=line.strip()[:80],
                        file=file_path,
                        line_start=i,
                        description=(
                            "Detected `config('app.debug')` fallback defaulting to `true`, which is unsafe for production."
                        ),
                        why_it_matters=(
                            "Unsafe defaults increase the chance of production trace leaks after deployment drift or env misconfiguration."
                        ),
                        suggested_fix=(
                            "Use `env('APP_DEBUG', false)` and enforce production config with `APP_DEBUG=false`."
                        ),
                        confidence=0.88,
                        tags=["laravel", "security", "debug", "trace-leak"],
                        evidence_signals=["app_debug_default=true"],
                    ),
                )

        if findings:
            return findings

        # Explicit false is safe and should not fire.
        if self._DEBUG_EXPLICIT_FALSE.search(content):
            return []

        # Missing configuration is not evidence of exposure; deployment
        # defaults and environment injection may live outside the repository.
        return []

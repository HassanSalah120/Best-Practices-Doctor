from __future__ import annotations

import re

from rules.devops._helpers import read_project_file
from rules.base import Rule
from rules.laravel._route_helpers import is_api_route_file, middleware_bases
from schemas.facts import Facts
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class MissingApiRateLimitHeadersRule(Rule):
    id = "missing-api-rate-limit-headers"
    name = "Missing API Rate Limit Headers"
    description = "Detects throttled API routes where rate-limit response headers may be stripped or absent"
    category = Category.OBSERVABILITY
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    type = "ast"
    severity_weight = 2
    confidence = "low"
    fix_suggestion = (
        "Laravel's ThrottleRequests middleware includes X-RateLimit-* headers by default. Ensure your "
        "custom rate limiter or response wrapper does not strip them."
    )
    examples = {
        "bad": "Route::middleware('throttle:api')->group(...); // custom response layer strips headers",
        "good": "429 responses preserve X-RateLimit-Limit, X-RateLimit-Remaining, and Retry-After headers.",
    }
    priority = 4
    group = "API Design"
    applies_to = ["route", "middleware"]
    references = ["RFC 6585 - 429 Too Many Requests"]
    related_rules = ["missing-rate-limiting", "sensitive-route-rate-limit-missing"]
    false_positive_notes = (
        "Laravel emits rate-limit headers by default. This is low-confidence and should be reviewed when "
        "custom middleware or API response wrappers are present."
    )
    detection_type = "regex"
    analysis_cost = "low"
    auto_fixable = False
    tags = {"domain": "laravel", "type": "quality", "concern": "rate-limit-headers"}

    _STRIP_PATTERN = re.compile(
        r"(?:withoutHeader|removeHeader|headers->remove)\s*\(\s*['\"]"
        r"(?:X-RateLimit(?:-[A-Za-z-]+)?|Retry-After)['\"]",
        re.IGNORECASE,
    )

    def analyze(self, facts: Facts, metrics: dict[str, MethodMetrics] | None = None) -> list[Finding]:
        throttled = [
            route
            for route in getattr(facts, "routes", []) or []
            if self._is_api_route(route) and "throttle" in middleware_bases(route.middleware or [])
        ]
        if not throttled:
            return []

        stripping = self._find_rate_limit_header_stripping(facts)
        if stripping is None:
            return []

        strip_file, strip_line = stripping
        return [
            self.create_finding(
                title="Throttled API routes should preserve rate-limit headers",
                file=strip_file,
                line_start=strip_line,
                context="api:rate-limit-headers",
                description=(
                    "Application code explicitly removes a rate-limit or retry header from a throttled API response."
                ),
                why_it_matters=(
                    "API clients need quota and retry headers to back off before repeated 429 responses."
                ),
                suggested_fix=self.fix_suggestion,
                confidence=0.60,
                tags=["laravel", "api", "rate-limit"],
                evidence_signals=["api_throttle_middleware=true", "rate_limit_header_stripping=true"],
            ),
        ]

    def _is_api_route(self, route: object) -> bool:
        return is_api_route_file(route)

    def _find_rate_limit_header_stripping(self, facts: Facts) -> tuple[str, int] | None:
        files = list(getattr(facts, "files", []) or [])
        for rel in files:
            norm = str(rel).replace("\\", "/")
            norm_low = norm.lower()
            if not norm_low.endswith((".php", ".ts", ".tsx", ".js", ".jsx")):
                continue
            if any(part in norm_low for part in ("vendor/", "node_modules/")):
                continue
            if not any(marker in norm_low for marker in ("middleware", "controller", "kernel", "response", "route", "http")):
                continue
            text = read_project_file(facts, norm)
            if "header" not in text.lower():
                continue
            match = self._STRIP_PATTERN.search(text)
            if match:
                return norm, text.count("\n", 0, match.start()) + 1
        return None

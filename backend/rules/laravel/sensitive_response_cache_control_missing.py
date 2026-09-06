"""
Sensitive Response Cache-Control Missing Rule

Detects sensitive authenticated routes without explicit no-store style cache controls.
"""

from __future__ import annotations

from core.semantic_tokens import contains_concept
from rules.base import Rule
from schemas.facts import Facts, MethodInfo, RouteInfo
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class SensitiveResponseCacheControlMissingRule(Rule):
    id = "sensitive-response-cache-control-missing"
    name = "Sensitive Response Missing Cache-Control"
    description = "Detects sensitive/authenticated responses without explicit no-store cache headers"
    category = Category.SECURITY
    default_severity = Severity.LOW
    default_classification = FindingClassification.ADVISORY
    type = "ast"

    _SENSITIVE_URI_TOKENS = ("billing", "invoice", "payment", "statement", "medical", "patient-record", "export", "download")
    _AUTH_MIDDLEWARE_TOKENS = ("auth", "sanctum", "verified")
    _CACHE_HARDENING_MIDDLEWARE_TOKENS = (
        "no.store",
        "nostore",
        "no-store",
        "cache.headers",
        "cache-control",
        "cache.control",  # Laravel middleware alias (dot notation)
        "nocache",
        "no_cache",
    )
    _CACHE_CONTROL_SIGNALS = ("cache-control", "no-store", "private, no-cache", "->header(")
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the sensitive response missing cache-control risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 3
    group = 'Sensitive Data'
    applies_to = ['global']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'cross-file'
    analysis_cost = 'high'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'sensitive-response-cache'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)

        for route in facts.routes or []:
            if not self._is_sensitive_route(route):
                continue
            if self._has_cache_hardening_middleware(route):
                continue
            if self._has_global_cache_hardening(facts):
                continue
            from rules.laravel._inertia_helpers import resolve_route_method

            method = resolve_route_method(route, facts)
            if method is None:
                continue
            if self._has_cache_control(method):
                continue
            confidence = 0.74
            if confidence + 1e-9 < min_confidence:
                continue
            findings.append(
                self.create_finding(
                    title="Sensitive response needs cache-policy review",
                    context=f"{route.method.upper()} {route.uri}",
                    file=route.file_path or method.file_path,
                    line_start=int(route.line_number or method.line_start or 1),
                    description=(
                        f"Sensitive route `{route.method.upper()} {route.uri}` does not show explicit no-store style cache header handling."
                    ),
                    why_it_matters="Cached sensitive responses can leak account or billing data on shared browsers/proxies.",
                    suggested_fix="Set `Cache-Control: no-store, private` (or equivalent) on sensitive authenticated response paths.",
                    related_methods=[method.method_fqn],
                    confidence=confidence,
                    tags=["laravel", "security", "cache-control", "privacy"],
                    evidence_signals=["sensitive_route=true", "cache_control_header_missing=true"],
                ),
            )
        return findings

    def _is_sensitive_route(self, route: RouteInfo) -> bool:
        method = str(route.method or "").strip().lower()
        if method != "get":
            return False
        from rules.laravel._route_helpers import middleware_bases

        middleware = middleware_bases(route.middleware or [])
        if not (middleware & set(self._AUTH_MIDDLEWARE_TOKENS)):
            return False
        uri = str(route.uri or "").lower()
        return contains_concept(uri, self._SENSITIVE_URI_TOKENS)

    def _has_global_cache_hardening(self, facts: Facts) -> bool:
        for middleware in facts.middleware or []:
            payload = " ".join((str(middleware.name or ""), str(middleware.fqcn or ""), str(middleware.file_path or ""))).lower()
            normalized = "".join(ch for ch in payload if ch.isalnum())
            if "nostore" in normalized or "cachecontrol" in normalized or "preventcache" in normalized:
                return True
        return False

    def _has_cache_hardening_middleware(self, route: RouteInfo) -> bool:
        middleware_tokens = [str(token or "").lower() for token in (route.middleware or [])]
        for middleware in middleware_tokens:
            # Check raw middleware name against tokens
            if any(signal in middleware for signal in self._CACHE_HARDENING_MIDDLEWARE_TOKENS):
                return True
            # Normalize: remove separators (dots, dashes, underscores) for fuzzy matching
            normalized = "".join(ch for ch in middleware if ch.isalnum())
            if "nostore" in normalized and "middleware" in normalized:
                return True
            if "nostorecache" in normalized:
                return True
            # Also check for cachecontrol pattern (handles cache-control, cache.control, cache_control)
            if "cachecontrol" in normalized:
                return True
        return False

    def _has_cache_control(self, method: MethodInfo) -> bool:
        calls = [str(c or "").lower() for c in (method.call_sites or [])]
        return any(
            ("->header(" in call and "cache-control" in call)
            or "responsenostore" in call
            or "withheaders" in call and "cache-control" in call
            for call in calls
        ) or any(any(sig in call for sig in self._CACHE_CONTROL_SIGNALS) for call in calls)

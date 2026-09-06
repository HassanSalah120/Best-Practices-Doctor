"""
Signed Routes Missing Signature Middleware Rule

Detects tracked-link / redirect / invitation style routes that likely should require
Laravel's signed middleware.
"""

from __future__ import annotations

import re

from core.semantic_tokens import contains_concept
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class SignedRoutesMissingSignatureMiddlewareRule(Rule):
    id = "signed-routes-missing-signature-middleware"
    name = "Signed Routes Missing Signature Middleware"
    description = "Detects routes that likely need signed middleware but do not have it"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]

    _SIGNED_TOKENS = ("track", "redirect", "unsubscribe", "verify", "invitation", "invite", "magic-link", "magiclink")

    # Patterns that indicate a notice/info page (not actual action)
    _NOTICE_TOKENS = ("notice", "info", "landing", "page", "show", "display")
    _INTERNAL_AUTH_TOKENS = ("auth", "verified", "password", "emailverification", "verification")
    _PUBLIC_LINK_TOKENS = ("track", "redirect", "unsubscribe", "magic-link", "magiclink")
    _ROUTE_PARAM_HINTS = ("token", "signature", "hash", "code", "invite", "invitation")
    _ROUTE_PARAM_RE = re.compile(r"\{(?P<name>[^}:]+)")
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the signed routes missing signature middleware risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Security Hardening'
    applies_to = ['middleware', 'route']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'cross-file'
    analysis_cost = 'high'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'signed-routes-signature'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        min_signal_count = int(self.get_threshold("min_signal_count", 2))
        min_confidence = float(self.get_threshold("min_confidence", 0.75))
        for route in facts.routes or []:
            method = str(route.method or "").lower().strip()
            if method not in {"get", "any"}:
                continue

            descriptor = " ".join(
                [
                    str(route.uri or "").lower(),
                    str(route.controller or "").lower(),
                    str(route.action or "").lower(),
                    str(route.name or "").lower(),
                ],
            )
            if not contains_concept(descriptor, self._SIGNED_TOKENS):
                continue

            # Skip notice/info pages that don't need signature (e.g., verify-email notice)
            if contains_concept(descriptor, self._NOTICE_TOKENS):
                continue

            mw_text = " ".join(str(x).lower() for x in (route.middleware or []))
            from rules.laravel._route_helpers import middleware_bases

            middleware = middleware_bases(route.middleware or [])
            if "signed" in middleware:
                continue
            if self._is_internal_auth_route(descriptor, middleware):
                continue
            signal_count, signal_evidence = self._intent_signals(route, descriptor)
            if signal_count < min_signal_count:
                continue

            confidence = min(0.95, 0.55 + (0.11 * signal_count))
            if middleware & {"auth", "verified", "sanctum", "passport"}:
                confidence = max(0.5, confidence - 0.12)
            if confidence < min_confidence:
                continue

            findings.append(
                self.create_finding(
                    title="Route likely handling signed links is missing signed middleware",
                    context=f"{str(route.method or '').upper()} {route.uri}",
                    file=route.file_path,
                    line_start=int(getattr(route, "line_number", 1) or 1),
                    description=(
                        f"Detected route `{str(route.method or '').upper()} {route.uri}` that looks like"
                        " a tracked-link, invitation, verification, or redirect handler without `signed` middleware."
                    ),
                    why_it_matters=(
                        "Tracked links and one-click actions often rely on signed URLs. Without signature"
                        " validation, attackers may tamper with redirect targets or protected actions."
                    ),
                    suggested_fix=(
                        "Protect the route with Laravel's `signed` middleware or validate signatures"
                        " explicitly with `hasValidSignature()` before processing the request."
                    ),
                    tags=["laravel", "security", "signed-urls", "routes"],
                    confidence=confidence,
                    evidence_signals=[
                        f"uri={route.uri}",
                        f"middleware={mw_text}",
                        f"signal_count={signal_count}",
                        f"min_signal_count={min_signal_count}",
                        *signal_evidence,
                        "signed_middleware_missing=true",
                    ],
                ),
            )
        return findings

    def _is_internal_auth_route(self, descriptor: str, middleware: set[str]) -> bool:
        if contains_concept(descriptor, self._PUBLIC_LINK_TOKENS):
            return False
        if "signed" in middleware:
            return False
        if middleware & {"auth", "verified", "sanctum", "passport"}:
            return True
        return contains_concept(descriptor, self._INTERNAL_AUTH_TOKENS)

    def _intent_signals(self, route, descriptor: str) -> tuple[int, list[str]]:
        signals: list[str] = []
        route_name = str(getattr(route, "name", "") or "").lower()
        uri = str(getattr(route, "uri", "") or "").lower()

        if contains_concept(descriptor, self._PUBLIC_LINK_TOKENS):
            signals.append("public_link_token=true")
        if contains_concept(descriptor, ("invitation", "invite")):
            signals.append("invitation_token=true")
        if contains_concept(descriptor, ("verify",)) and "email/verify" not in uri:
            signals.append("verify_token=true")
        if route_name and contains_concept(route_name, self._SIGNED_TOKENS):
            signals.append("route_name_hint=true")

        params = [str(m.groupdict().get("name") or "").lower() for m in self._ROUTE_PARAM_RE.finditer(uri)]
        if any(contains_concept(param, self._ROUTE_PARAM_HINTS) for param in params):
            signals.append("route_param_hint=true")

        unique = list(dict.fromkeys(signals))
        return len(unique), unique

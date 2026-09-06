"""
Sensitive Routes Missing Verified Middleware Rule

Detects auth-protected web routes for sensitive modules that do not require verified emails.
"""

from __future__ import annotations

from core.project_recommendations import (
    enabled_capabilities,
    enabled_team_standards,
    project_aware_guidance,
    recommendation_context_tags,
)
from core.semantic_tokens import contains_concept, matched_concepts
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class SensitiveRoutesMissingVerifiedMiddlewareRule(Rule):
    id = "sensitive-routes-missing-verified-middleware"
    name = "Sensitive Routes Missing Verified Middleware"
    description = "Detects sensitive web routes missing verified middleware"
    category = Category.SECURITY
    default_severity = Severity.MEDIUM
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_livewire",
    ]

    _SENSITIVE_TOKENS = (
        "billing",
        "subscription",
        "payment",
        "checkout",
        "clinic",
        "patient",
        "claim",
        "lab",
    )
    _PUBLIC_TOKENS = ("login", "register", "password", "reset", "verification", "verify", "webhook")
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the sensitive routes missing verified middleware risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Sensitive Data'
    applies_to = ['middleware', 'route']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'cross-file'
    analysis_cost = 'high'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'sensitive-routes-verified'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        capabilities = enabled_capabilities(facts)
        team_standards = enabled_team_standards(facts)
        for route in facts.routes or []:
            if not self._is_web_route(route):
                continue
            uri = str(route.uri or "").strip().lower()
            if not uri or contains_concept(uri, self._PUBLIC_TOKENS):
                continue

            descriptor = " ".join(
                [
                    uri,
                    str(route.controller or "").lower(),
                    str(route.action or "").lower(),
                    str(route.name or "").lower(),
                ],
            )
            matched_tokens = self._matched_sensitive_tokens(descriptor)
            if not matched_tokens:
                continue

            mw_text = self._mw_text(route.middleware or [])
            from rules.laravel._route_helpers import middleware_bases

            bases = middleware_bases(route.middleware or [])
            if not (bases & {"auth", "sanctum", "passport"}):
                continue
            if "verified" in bases:
                continue
            guidance = project_aware_guidance(facts, focus="orchestration_boundaries")

            findings.append(
                self.create_finding(
                    title="Sensitive route appears to be missing verified middleware",
                    context=f"{str(route.method or '').upper()} {route.uri}",
                    file=route.file_path,
                    line_start=int(getattr(route, "line_number", 1) or 1),
                    description=(
                        f"Detected sensitive route `{str(route.method or '').upper()} {route.uri}`"
                        " with auth protection but without `verified` middleware."
                    ),
                    why_it_matters=(
                        "Email verification is commonly used to harden billing, account, clinic,"
                        " and operational modules against unverified-user access."
                    ),
                    suggested_fix=(
                        "Add `verified` middleware to the enclosing route group or route definition,"
                        " or keep only explicitly public onboarding flows outside verified groups."
                    ) + (f"\n\nProject-aware guidance:\n{guidance}" if guidance else ""),
                    tags=["laravel", "security", "routes", "email-verification", *recommendation_context_tags(facts)],
                    confidence=0.81,
                    evidence_signals=[
                        f"uri={route.uri}",
                        f"middleware={mw_text}",
                        "verified_middleware_missing=true",
                    ],
                    metadata={
                        "decision_profile": {
                            "decision": "emit",
                            "project_business_context": str(getattr(getattr(facts, "project_context", None), "project_business_context", "unknown") or "unknown"),
                            "capabilities": sorted(capabilities),
                            "team_standards": sorted(team_standards),
                            "decision_summary": "Sensitive account/billing route requires verified middleware under current project context.",
                            "decision_reasons": [
                                f"sensitive_tokens={','.join(matched_tokens)}",
                                "verified_middleware_missing=true",
                            ],
                        },
                    },
                ),
            )
        return findings

    def _is_web_route(self, route_or_path) -> bool:
        from rules.laravel._route_helpers import is_web_route_file
        return is_web_route_file(route_or_path)

    @staticmethod
    def _mw_text(middleware: list[str]) -> str:
        return " ".join(str(x).lower() for x in middleware)

    def _matched_sensitive_tokens(self, descriptor: str) -> list[str]:
        return matched_concepts(descriptor, self._SENSITIVE_TOKENS)

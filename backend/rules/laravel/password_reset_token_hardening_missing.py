"""
Password Reset Token Hardening Missing Rule

Detects custom password reset handlers without obvious token hardening flow.
"""

from __future__ import annotations

from core.semantic_tokens import contains_concept
from rules.base import Rule
from rules.laravel._inertia_helpers import resolve_route_method
from schemas.facts import Facts, MethodInfo, RouteInfo
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class PasswordResetTokenHardeningMissingRule(Rule):
    id = "password-reset-token-hardening-missing"
    name = "Password Reset Token Hardening Missing"
    description = "Detects reset-password handlers missing visible broker/token hardening flow"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"

    _RESET_URI_TOKENS = ("reset password", "password reset", "forgot password", "password update")
    _SAFE_FLOW_SIGNALS = ("password::reset(", "broker()->reset(", "passwordbroker", "resettokens")
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the password reset token hardening missing risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Sensitive Data'
    applies_to = ['global']
    references = ['OWASP A07:2021 - Identification and Authentication Failures', 'CWE-521']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'cross-file'
    analysis_cost = 'high'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'password-reset-token'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)

        for route in facts.routes or []:
            if not self._is_reset_route(route):
                continue
            method = resolve_route_method(route, facts)
            if method is None:
                continue
            if self._has_safe_reset_flow(method):
                continue
            if not self._appears_to_handle_reset_token(method):
                continue
            confidence = 0.84
            if confidence + 1e-9 < min_confidence:
                continue
            findings.append(
                self.create_finding(
                    title="Password reset handler lacks visible token hardening flow",
                    context=f"{route.method.upper()} {route.uri}",
                    file=route.file_path or method.file_path,
                    line_start=int(route.line_number or method.line_start or 1),
                    description="Detected custom reset-password flow without visible password broker/token lifecycle handling.",
                    why_it_matters="Weak token lifecycle handling can allow replay or stale-token account takeover.",
                    suggested_fix=(
                        "Use Laravel Password Broker reset flow (hashed tokens, TTL, one-time use) and invalidate prior sessions/tokens on reset."
                    ),
                    related_methods=[method.method_fqn],
                    confidence=confidence,
                    tags=["laravel", "security", "password-reset", "token"],
                    evidence_signals=["password_reset_route=true", "broker_flow_missing=true"],
                ),
            )
        return findings

    def _is_reset_route(self, route: RouteInfo) -> bool:
        method = str(route.method or "").strip().lower()
        if method not in {"post", "put", "patch"}:
            return False
        payload = " ".join(
            [
                str(route.uri or "").lower(),
                str(route.name or "").lower(),
                str(route.action or "").lower(),
                str(route.controller or "").lower(),
            ],
        )
        return contains_concept(payload, self._RESET_URI_TOKENS)

    def _has_safe_reset_flow(self, method: MethodInfo) -> bool:
        calls = [str(c or "").lower() for c in (method.call_sites or [])]
        return any(any(sig in call for sig in self._SAFE_FLOW_SIGNALS) for call in calls)

    def _appears_to_handle_reset_token(self, method: MethodInfo) -> bool:
        calls = [str(c or "").lower() for c in (method.call_sites or [])]
        joined = " ".join(calls)
        token_lookup = any(
            signal in joined
            for signal in (
                "password_reset_tokens",
                "password_resets",
                "hash::check",
                "hasher->check",
                "->where('token'",
                '->where("token"',
            )
        )
        password_write = any(
            signal in joined
            for signal in ("hash::make", "hasher->make", "->forcefill", "->update", "->save")
        )
        return token_lookup and password_write


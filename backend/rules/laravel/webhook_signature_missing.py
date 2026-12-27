"""
Webhook Signature Missing Rule

Detects webhook/callback routes that do not show explicit signature verification.
"""


from __future__ import annotations

import re

from core.semantic_tokens import contains_concept
from rules.base import Rule
from rules.laravel._inertia_helpers import resolve_route_method
from rules.laravel._route_helpers import middleware_bases
from schemas.facts import Facts, MethodInfo, RouteInfo
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class WebhookSignatureMissingRule(Rule):
    id = "webhook-signature-missing"
    name = "Webhook Signature Verification Missing"
    description = "Detects webhook handlers lacking visible signature verification"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"

    _WEBHOOK_TOKENS = (
        "webhook",
        "stripe",
        "twilio",
        "paymob",
        "github",
        "slack",
    )
    _SIGNATURE_MIDDLEWARE_TOKENS = (
        "signed",
        "signature",
        "verify.webhook",
        "validate.webhook",
        "webhook.signature",
        "hmac",
        "verifywebhook",
        "webhookverifier",
        "webhookvalidator",
    )
    _SIGNATURE_CALL_TOKENS = (
        "validatesignature",
        "verifysignature",
        "hasvalidsignature",
        "signaturevalidator",
        "constructevent",
        "webhooksignature",
        "hmac",
    )
    _INTERNAL_MANAGEMENT_ACTIONS = {
        "retry",
        "retryall",
        "retry_all",
        "replay",
        "resend",
        "reprocess",
        "destroy",
        "delete",
        "show",
        "index",
    }
    _INTERNAL_MANAGEMENT_URI_PATTERN = re.compile(
        r"/(?:retry|retry-all|retry_all|resend|replay|reprocess)(?:/|$)",
        re.IGNORECASE,
    )
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the webhook signature verification missing risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Security Hardening'
    applies_to = ['global']
    references = ['OWASP A05:2021 - Security Misconfiguration']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'cross-file'
    analysis_cost = 'high'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'webhook-signature'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        findings: list[Finding] = []
        if bool(self.get_threshold("require_external_integrations_capability", False)) and not self._capability_enabled(
            facts,
            "external_integrations_heavy",
        ):
            return findings
        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)

        for route in facts.routes or []:
            if not self._looks_like_webhook_route(route):
                continue
            if self._has_signature_middleware(route):
                continue

            method = resolve_route_method(route, facts)
            if method is None:
                # High-confidence-first: if we cannot resolve handler method, do not fire.
                continue
            if self._method_has_signature_verification(method):
                continue
            if self._method_has_internal_authz(method):
                continue

            confidence = 0.9
            if confidence + 1e-9 < min_confidence:
                continue

            method_ref = method.method_fqn
            findings.append(
                self.create_finding(
                    title="Webhook handler appears to miss signature verification",
                    context=f"{route.method.upper()} {route.uri}",
                    file=route.file_path or method.file_path,
                    line_start=int(getattr(route, "line_number", method.line_start or 1) or 1),
                    description=(
                        f"Detected webhook/callback route `{route.method.upper()} {route.uri}` mapped to `{method_ref}` "
                        "without visible signature validation in middleware or handler code."
                    ),
                    why_it_matters=(
                        "Unsigned webhook handlers can be forged by attackers, leading to unauthorized state changes and payment/integration abuse."
                    ),
                    suggested_fix=(
                        "Add provider signature validation (HMAC/signature header verification) in middleware or the action method, "
                        "and reject invalid signatures before processing payloads."
                    ),
                    related_methods=[method_ref],
                    tags=["laravel", "security", "webhook", "signature", "integrations"],
                    confidence=confidence,
                    evidence_signals=[
                        f"route={route.method.upper()} {route.uri}",
                        f"handler={method_ref}",
                        "signature_middleware_missing=true",
                        "signature_call_missing=true",
                    ],
                ),
            )

        return findings

    def _looks_like_webhook_route(self, route: RouteInfo) -> bool:
        method = str(route.method or "").strip().lower()
        if method not in {"post", "put", "patch", "any", "match"}:
            return False

        action_name = str(route.action or "").strip().lower()
        if action_name in self._INTERNAL_MANAGEMENT_ACTIONS:
            return False

        uri = str(route.uri or "").strip().lower()
        if self._INTERNAL_MANAGEMENT_URI_PATTERN.search(uri):
            return False

        bases = middleware_bases(getattr(route, "middleware", []) or [])
        if bases & {"role", "permission", "can", "admin"}:
            return False

        payload = " ".join(
            [
                uri,
                str(route.controller or "").lower(),
                action_name,
                str(route.name or "").lower(),
            ],
        )
        if contains_concept(payload, ("webhook",)):
            return True
        provider = contains_concept(payload, (token for token in self._WEBHOOK_TOKENS if token != "webhook"))
        event_receiver = contains_concept(payload, ("event", "notification", "hook"))
        return provider and event_receiver

    def _has_signature_middleware(self, route: RouteInfo) -> bool:
        return contains_concept(route.middleware or [], self._SIGNATURE_MIDDLEWARE_TOKENS)

    def _method_has_signature_verification(self, method: MethodInfo) -> bool:
        call_sites = [str(call or "").lower() for call in (method.call_sites or [])]
        if not call_sites:
            return False
        return any(
            any(signal in call for signal in self._SIGNATURE_CALL_TOKENS)
            for call in call_sites
        )

    def _method_has_internal_authz(self, method: MethodInfo) -> bool:
        call_sites = [str(call or "").lower() for call in (method.call_sites or [])]
        if not call_sites:
            return False
        return any(
            "authorize(" in call or "gate::" in call or "authorizeresource(" in call
            for call in call_sites
        )

    def _capability_enabled(self, facts: Facts, key: str) -> bool:
        project_context = getattr(facts, "project_context", None)
        payload = None
        if project_context is not None:
            capabilities = getattr(project_context, "capabilities", {}) or {}
            payload = capabilities.get(key)
            if payload is None:
                payload = (getattr(project_context, "backend_capabilities", {}) or {}).get(key)
        return bool(isinstance(payload, dict) and payload.get("enabled"))

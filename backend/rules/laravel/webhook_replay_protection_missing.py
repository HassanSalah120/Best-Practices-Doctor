"""
Webhook Replay Protection Missing Rule

Detects webhook handlers that validate signatures but do not show replay-window checks.
"""

from __future__ import annotations

import re

from core.semantic_tokens import contains_concept
from rules.base import Rule
from rules.laravel._inertia_helpers import resolve_route_method
from schemas.facts import Facts, MethodInfo, RouteInfo
from schemas.finding import Category, Finding, FindingClassification, Severity
from schemas.metrics import MethodMetrics


class WebhookReplayProtectionMissingRule(Rule):
    id = "webhook-replay-protection-missing"
    name = "Webhook Replay Protection Missing"
    description = "Detects webhook handlers without visible timestamp/nonce replay protection"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    default_classification = FindingClassification.RISK
    type = "ast"

    _WEBHOOK_TOKENS = ("webhook", "stripe", "twilio", "paymob")
    _SIGNATURE_SIGNALS = ("validatesignature", "verifysignature", "hmac", "constructevent")
    _REPLAY_SIGNALS = ("timestamp", "nonce", "replay", "cache::add(", "isrecent", "withinwindow", "constructevent", "event_id", "eventid", "firstorcreate", "updateorcreate")
    _MUTATION_SIGNALS = ("create(", "update(", "delete(", "save(", "insert(", "dispatch(", "sync(")
    _REPLAY_MIDDLEWARE_TOKENS = (
        "webhook_replay_guard",
        "webhook.replay.guard",
        "preventreplay",
        "prevent_webhook_replay",
        "preventwebhookreplay",
        "replay_guard",
        "webhook_guard",
    )
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the webhook replay protection missing risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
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
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'webhook-replay-protection'}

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
            if not self._looks_like_webhook(route):
                continue
            method = resolve_route_method(route, facts)
            if method is None:
                continue
            if not self._has_signature_validation(method):
                continue
            if self._has_replay_guard(method, route.middleware or []):
                continue
            calls = [str(call or "").lower() for call in (method.call_sites or [])]
            if not any(any(signal in call for signal in self._MUTATION_SIGNALS) for call in calls):
                continue
            confidence = 0.84
            if confidence + 1e-9 < min_confidence:
                continue
            findings.append(
                self.create_finding(
                    title="State-changing webhook needs replay-protection review",
                    context=f"{route.method.upper()} {route.uri}",
                    file=route.file_path or method.file_path,
                    line_start=int(route.line_number or method.line_start or 1),
                    description="A state-changing webhook has a visible signature check, but no visible provider tolerance, event-ID deduplication, timestamp, or nonce signal.",
                    why_it_matters="Signed payloads can still be replayed if freshness/nonces are not enforced.",
                    suggested_fix=(
                        "Validate provider timestamp tolerance and enforce nonce/event-id deduplication "
                        "(for example cache/store seen IDs for a bounded TTL)."
                    ),
                    related_methods=[method.method_fqn],
                    confidence=confidence,
                    tags=["laravel", "security", "webhook", "replay"],
                    evidence_signals=["signature_validation=true", "state_change=true", "replay_guard=false"],
                ),
            )
        return findings

    def _looks_like_webhook(self, route: RouteInfo) -> bool:
        method = str(route.method or "").strip().lower()
        if method not in {"post", "put", "patch", "any", "match"}:
            return False
        payload = " ".join(
            [
                str(route.uri or "").lower(),
                str(route.name or "").lower(),
                str(route.controller or "").lower(),
                str(route.action or "").lower(),
            ],
        )
        if contains_concept(payload, ("webhook",)):
            return True
        return contains_concept(payload, (token for token in self._WEBHOOK_TOKENS if token != "webhook")) and contains_concept(payload, ("event", "notification", "hook"))

    def _has_signature_validation(self, method: MethodInfo) -> bool:
        calls = [str(c or "").lower() for c in (method.call_sites or [])]
        return any(any(sig in call for sig in self._SIGNATURE_SIGNALS) for call in calls)

    def _has_replay_guard(self, method: MethodInfo, route_middleware: list[str]) -> bool:
        # Check method call sites for replay protection
        calls = [str(c or "").lower() for c in (method.call_sites or [])]
        if any(any(sig in call for sig in self._REPLAY_SIGNALS) for call in calls):
            return True

        # Check route middleware for replay guard middleware
        for item in route_middleware or []:
            raw = str(item or "").lower()
            squashed = re.sub(r"[^a-z0-9]", "", raw)
            for token in self._REPLAY_MIDDLEWARE_TOKENS:
                token_low = token.lower()
                token_squashed = re.sub(r"[^a-z0-9]", "", token_low)
                if token_low in raw or (token_squashed and token_squashed in squashed):
                    return True
        return False

    def _capability_enabled(self, facts: Facts, key: str) -> bool:
        project_context = getattr(facts, "project_context", None)
        payload = None
        if project_context is not None:
            capabilities = getattr(project_context, "capabilities", {}) or {}
            payload = capabilities.get(key)
            if payload is None:
                payload = (getattr(project_context, "backend_capabilities", {}) or {}).get(key)
        return bool(isinstance(payload, dict) and payload.get("enabled"))

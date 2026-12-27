"""
Missing Auth On Mutating API Routes Rule

Detects state-changing routes in routes/api.php that appear to be missing auth middleware.
"""

from __future__ import annotations

import re

from core.semantic_tokens import contains_concept
from rules.base import Rule
from schemas.facts import Facts
from schemas.finding import Category, Finding, Severity
from schemas.metrics import MethodMetrics


class MissingAuthOnMutatingApiRoutesRule(Rule):
    id = "missing-auth-on-mutating-api-routes"
    name = "Missing Auth On Mutating API Routes"
    description = "Detects mutating API routes that are not protected by auth middleware"
    category = Category.SECURITY
    default_severity = Severity.HIGH
    type = "regex"
    applicable_project_types = [
        "laravel_blade",
        "laravel_inertia_react",
        "laravel_inertia_vue",
        "laravel_api",
        "laravel_livewire",
    ]

    _public_uri = re.compile(
        r"(^|/)(login|logout|register|password|forgot|reset|verification|verify|token|otp|2fa|"
        r"sanctum/csrf-cookie|webhook|health|status|up|ping)(/|$)",
        re.IGNORECASE,
    )
    _public_action = re.compile(
        r"(login|logout|register|forgot|reset|verify|verification|password|otp|twofactor|token|csrf|webhook|health|status|ping)",
        re.IGNORECASE,
    )
    # Intentionally guest-accessible public surfaces (contact/newsletter-style
    # flows) are outside the auth-middleware scope. Mirrors the rate-limiting
    # wrapper's public-form taxonomy.
    _public_form = re.compile(
        r"(^|/)(contact|feedback|support|newsletter|lead|request-demo|demo-request)(/|$)",
        re.IGNORECASE,
    )
    _state_changing = {"post", "put", "patch", "delete", "any"}
    severity_weight = 0
    confidence = 'high'
    fix_suggestion = 'Remove the missing auth on mutating api routes risk and enforce the relevant Laravel/React security control at the boundary. Add a regression test that proves unsafe input or configuration is rejected.'
    examples = {}
    priority = 1
    group = 'Access Control'
    applies_to = ['route']
    references = ['OWASP A07:2021 - Identification and Authentication Failures', 'CWE-287']
    related_rules = []
    false_positive_notes = 'May be a false positive when protection is enforced by upstream middleware, shared policy, or infrastructure not visible to the scanner.'
    detection_type = 'regex'
    analysis_cost = 'low'
    auto_fixable = False
    tags = {'domain': 'laravel', 'type': 'security', 'concern': 'auth-on-mutating'}

    def analyze(
        self,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        routes = [r for r in (facts.routes or []) if self._is_api_routes_file(r)]
        return self._analyze_routes(routes)

    def analyze_regex(
        self,
        file_path: str,
        content: str,
        facts: Facts,
        metrics: dict[str, MethodMetrics] | None = None,
    ) -> list[Finding]:
        # Preferred path: consume enriched Facts routes (includes group inheritance).
        from_facts = [r for r in (facts.routes or []) if self._is_same_file(r.file_path or "", file_path)]
        if from_facts:
            return self._analyze_routes(from_facts)

        # Fallback for direct unit tests that only provide regex input.
        return []

    def _is_state_changing_method(self, method: str) -> bool:
        m = (method or "").strip().lower().replace(" ", "")
        if not m:
            return False
        if m in self._state_changing:
            return True
        if any(tok in m for tok in ("post", "put", "patch", "delete")) and ("|" in m or "," in m or "match" in m):
            return True
        return m == "match"

    def _is_public_uri(self, uri: str) -> bool:
        u = (uri or "").strip().strip("/")
        if not u:
            return False
        return bool(self._public_uri.search(u))

    def _is_api_routes_file(self, route_or_path) -> bool:
        from rules.laravel._route_helpers import is_api_route_file
        return is_api_route_file(route_or_path)

    def _is_same_file(self, a: str, b: str) -> bool:
        return (a or "").replace("\\", "/").lower() == (b or "").replace("\\", "/").lower()

    def _has_auth_middleware(self, middleware: list[str]) -> bool:
        from rules.laravel._route_helpers import middleware_bases

        bases = middleware_bases(middleware)
        if bases & {"auth", "sanctum", "passport", "jwt", "token.auth", "can", "signed", "bearer", "token"}:
            return True

        # Direct token/auth middleware recognition (e.g. fhir.auth, api.auth, AuthenticateFhir)
        for item in middleware or []:
            low = str(item or "").strip().lower()
            if any(k in low for k in ("auth", "sanctum", "passport", "jwt", "token")):
                return True
        return False

    def _is_read_only_query_operation(self, uri: str, action: str, controller: str) -> bool:
        """FHIR terminology and complex query endpoints that allow POST for payload parameters without mutating state."""
        action_low = (action or "").strip().lower()
        uri_low = (uri or "").strip().lower()
        controller_low = (controller or "").strip().lower()

        # FHIR RPC query operations
        fhir_read_operations = {"$translate", "$lookup", "$subsumes", "$expand", "$validate-code", "$validate", "$everything"}
        if any(op in uri_low for op in fhir_read_operations):
            return True

        # Read-only controller actions that accept POST for large search payloads
        if any(tok in controller_low for tok in ("terminology", "search", "lookup")):
            if action_low in {"translate", "lookup", "subsumes", "expand", "validate", "validatecode", "search", "read"}:
                return True

        return False

    def _is_public_form(self, uri: str) -> bool:
        u = (uri or "").strip().strip("/")
        if not u:
            return False
        return bool(self._public_form.search(u))

    def _is_public_auth_action(self, controller: str, action: str) -> bool:
        payload = f"{controller}@{action}"
        return contains_concept(
            payload,
            ("login", "logout", "register", "forgot", "reset", "verify", "verification", "password", "otp", "twofactor", "token", "csrf", "webhook", "health", "status", "ping"),
        )

    def _analyze_routes(self, routes: list) -> list[Finding]:
        out: list[Finding] = []
        min_confidence = float(self.get_threshold("min_confidence", 0.0) or 0.0)
        require_state_changing = bool(self.get_threshold("require_state_changing_method", True))
        respect_public_allowlist = bool(self.get_threshold("respect_public_route_allowlist", True))

        for route in routes:
            if not self._is_api_routes_file(route):
                continue

            method = str(route.method or "").strip().lower()
            uri = str(route.uri or "").strip()
            if require_state_changing and not self._is_state_changing_method(method):
                continue
            controller = str(route.controller or "").strip()
            action = str(route.action or "").strip()
            if respect_public_allowlist and self._is_public_uri(uri):
                continue
            if respect_public_allowlist and self._is_public_auth_action(controller, action):
                continue
            if self._is_public_form(uri):
                continue
            if self._is_read_only_query_operation(uri, action, controller):
                continue
            if self._has_auth_middleware(route.middleware or []):
                continue

            context = f"{method.upper()} {uri}"
            if controller and action:
                context = f"{context} -> {controller}@{action}"

            evidence = [
                f"route_file={route.file_path}",
                f"method={method.upper()}",
                f"uri={uri}",
                "auth_middleware_missing",
            ]
            if controller and action:
                evidence.append("controller_action_present=true")
            if self._is_public_uri(uri) or self._is_public_auth_action(controller, action):
                evidence.append("public_allowlist_checked=true")

            confidence = 0.8 if controller and action else 0.74
            if confidence + 1e-9 < min_confidence:
                continue
            out.append(
                self.create_finding(
                    title="Mutating API route appears to be missing auth middleware",
                    context=context,
                    file=route.file_path,
                    line_start=int(getattr(route, "line_number", 1) or 1),
                    description=(
                        f"Detected state-changing API route `{method.upper()} {uri}` without auth middleware."
                    ),
                    why_it_matters=(
                        "Unprotected mutating endpoints can allow unauthorized data changes. "
                        "In multi-tenant SaaS, this increases cross-tenant access risk."
                    ),
                    suggested_fix=(
                        "Protect this route with auth middleware (for example `auth:sanctum`) "
                        "or move it under an authenticated group."
                    ),
                    tags=["laravel", "routes", "security", "auth", "multi-tenant"],
                    confidence=confidence,
                    related_methods=[f"{controller}@{action}"] if controller and action else [],
                    evidence_signals=evidence,
                ),
            )

        return out
